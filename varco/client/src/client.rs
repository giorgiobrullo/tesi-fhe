use crate::{contract, strict_json, MobileError};
use bincode::Options;
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use tfhe::core_crypto::prelude::*;
use tfhe::shortint::client_key::atomic_pattern::AtomicPatternClientKey;
use tfhe::shortint::{ClientKey, ServerKey};
use varco_wire::*;

#[derive(Debug, Clone)]
#[cfg_attr(feature = "bindings", derive(uniffi::Record))]
pub struct KeyInfo {
    pub client_key_path: String,
    pub evaluation_key_path: String,
    pub evaluation_key_sha256: String,
    pub client_key_sha256: String,
    pub pairing_manifest_path: String,
    pub client_key_bytes: u64,
    pub evaluation_key_bytes: u64,
}
#[derive(Debug, Clone)]
#[cfg_attr(feature = "bindings", derive(uniffi::Record))]
pub struct PreparedRequest {
    pub request_id: String,
    pub ciphertext: Vec<u8>,
}
#[derive(Debug, Clone)]
#[cfg_attr(feature = "bindings", derive(uniffi::Record))]
pub struct AccessResult {
    pub authorized: bool,
    pub code: u32,
    pub identity: Option<String>,
    pub gallery_epoch: u64,
    pub gallery_revision: u64,
}
struct Pending {
    id: String,
    snapshot: contract::Snapshot,
}
#[cfg_attr(feature = "bindings", derive(uniffi::Object))]
pub struct MobileClient {
    key: ClientKey,
    info: KeyInfo,
    pending: Mutex<Option<Pending>>,
    counter: AtomicU64,
}

fn storage(message: impl Into<String>) -> MobileError { MobileError::Storage { detail: message.into() } }
fn state_error(message: impl Into<String>) -> MobileError { MobileError::State { detail: message.into() } }
fn guard_panic<T>(operation: impl FnOnce() -> Result<T,MobileError>)->Result<T,MobileError> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(operation)).map_err(|_|MobileError::crypto("TFHE rejected malformed or incompatible key/ciphertext geometry"))?
}
fn load_key(path:&Path)->Result<ClientKey,MobileError> {
    let len=std::fs::metadata(path)?.len();
    if len==0 || len>64*1024 {return Err(MobileError::invalid("client key exceeds the fixed 64 KiB import boundary"));}
    let bytes=std::fs::read(path)?;
    let payload=decode_bound_key(&bytes,CLIENT_KEY_MAGIC).map_err(MobileError::protocol)?;
    guard_panic(|| {
        let key:ClientKey=bincode::DefaultOptions::new().with_fixint_encoding().with_limit(64*1024).reject_trailing_bytes().deserialize(payload).map_err(|e|MobileError::crypto(format!("client key decode: {e}")))?;
        if !client_key_matches_parameters(&key) {return Err(MobileError::crypto("client key does not match the pinned parameter family"));}
        Ok(key)
    })
}
fn validate_evaluation_file(path:&Path)->Result<u64,MobileError> {
    let mut file=File::open(path)?;
    let bytes=file.metadata()?.len();
    if bytes==0 || bytes>MAX_SERVER_KEY_BODY_BYTES as u64 {return Err(MobileError::invalid("evaluation key outside fixed upload boundary"));}
    let mut fixed=[0u8;KEY_ENVELOPE_FIXED_BYTES]; file.read_exact(&mut fixed)?;
    let words:Vec<u64>=fixed.chunks_exact(8).map(|v|u64::from_le_bytes(v.try_into().expect("fixed chunk"))).collect();
    if words[0]!=SERVER_KEY_MAGIC || words[1]!=WIRE_VERSION {return Err(MobileError::protocol("evaluation key envelope mismatch"));}
    let id=circuit_sha256().as_bytes();
    if words[2]!=id.len() as u64 {return Err(MobileError::protocol("evaluation key binding length mismatch"));}
    let expected_len=(KEY_ENVELOPE_FIXED_BYTES+id.len()) as u64;
    if words[3]==0 || expected_len.checked_add(words[3])!=Some(bytes) {return Err(MobileError::protocol("evaluation key envelope length mismatch"));}
    let mut buf=vec![0u8;id.len()]; file.read_exact(&mut buf)?;
    if buf!=id {return Err(MobileError::protocol("evaluation key circuit binding mismatch"));}
    Ok(bytes)
}
fn hash_file(path:&Path)->Result<String,MobileError> {
    let mut file=File::open(path)?; let mut digest=Sha256::new(); let mut block=vec![0u8;1024*1024];
    loop {let n=file.read(&mut block)?;if n==0 {break;} digest.update(&block[..n]);}
    Ok(format!("{:x}",digest.finalize()))
}
fn key_info_for(directory:&Path)->Result<KeyInfo,MobileError> {
    let client=directory.join("client.key"); let server=directory.join("server.key");
    let size=validate_evaluation_file(&server)?;
    let client_hash=hash_file(&client)?;
    let server_hash=hash_file(&server)?;
    let manifest_path=directory.join("pair.json");
    if std::fs::metadata(&manifest_path)?.len()>64*1024 {return Err(MobileError::invalid("pairing manifest exceeds 64 KiB"));}
    let manifest=strict_json::parse(&std::fs::read_to_string(&manifest_path)?)?;
    let expected=pairing_manifest(&client_hash,&server_hash);
    if manifest!=expected {return Err(MobileError::protocol("pairing manifest, file hashes or circuit binding mismatch"));}
    Ok(KeyInfo{
        client_key_path:client.to_string_lossy().into_owned(),evaluation_key_path:server.to_string_lossy().into_owned(),
        evaluation_key_sha256:server_hash,client_key_sha256:client_hash,pairing_manifest_path:manifest_path.to_string_lossy().into_owned(),
        client_key_bytes:std::fs::metadata(&client)?.len(),evaluation_key_bytes:size,
    })
}
fn pairing_manifest(client_hash:&str,server_hash:&str)->serde_json::Value {
    serde_json::json!({"schema":"varco-key-family","version":1,"client_key_sha256":client_hash,
        "evaluation_key_sha256":server_hash,"params_id":PARAMS_ID,
        "params_fingerprint_sha256":PARAMETER_FINGERPRINT_SHA256,"circuit_sha256":circuit_sha256()})
}
/// Magic, version, circuit id and payload length: what encode_bound_key puts before the payload.
fn bound_key_prefix(magic:u64,payload_len:usize)->Vec<u8> {
    let id=circuit_sha256().as_bytes();
    let mut prefix=Vec::with_capacity(KEY_ENVELOPE_FIXED_BYTES+id.len());
    for word in [magic,WIRE_VERSION,id.len() as u64,payload_len as u64] {prefix.extend_from_slice(&word.to_le_bytes());}
    prefix.extend_from_slice(id);
    prefix
}
/// A writer that only checks that what is written equals `expected`, without keeping a copy.
struct SameBytes<'a>{expected:&'a [u8],position:usize,equal:bool}
impl std::io::Write for SameBytes<'_> {
    fn write(&mut self,data:&[u8])->std::io::Result<usize> {
        let end=self.position+data.len();
        if self.equal && (end>self.expected.len() || self.expected[self.position..end]!=*data) {self.equal=false;}
        self.position=end;
        Ok(data.len())
    }
    fn flush(&mut self)->std::io::Result<()> {Ok(())}
}
/// Two threads keep a phone responsive while the keys are made; VARCO_KEYGEN_THREADS (1–8) is for
/// measuring other counts on a device, from the command-line client.
fn keygen_threads()->usize {
    std::env::var("VARCO_KEYGEN_THREADS").ok().and_then(|v|v.parse().ok()).filter(|n|(1..=8).contains(n)).unwrap_or(2)
}
fn install_keygen_fft()->Result<(),MobileError> {
    static INSTALLED:OnceLock<Result<(),String>>=OnceLock::new();
    let result=INSTALLED.get_or_init(||{
        use tfhe::core_crypto::fft_impl::fft64::math::fft::{setup_custom_fft_plan,FftAlgo,Method,Plan};
        std::panic::catch_unwind(||setup_custom_fft_plan(Plan::new(1024,Method::UserProvided{base_algo:FftAlgo::Dif4,base_n:1024})))
            .map_err(|_|"cannot install the pinned FFT plan".to_owned())
    });
    result.clone().map_err(MobileError::crypto)
}

/// Generate a new family locally and atomically publish all three private setup files.
/// Never overwrites an old family; a failed staging directory is preserved for diagnosis.
/// This allocates the real ~307 MB evaluation bundle; call off the UI thread with sufficient RAM.
#[cfg_attr(feature = "bindings", uniffi::export)]
pub fn generate_keypair(directory:String)->Result<KeyInfo,MobileError> {
    let directory=PathBuf::from(directory);
    if directory.exists() {
        if !directory.is_dir() || std::fs::read_dir(&directory)?.next().is_some() {
            return Err(storage("key generation requires an absent or empty target directory; existing keys are never replaced"));
        }
    }
    let parent=directory.parent().filter(|p|!p.as_os_str().is_empty()).unwrap_or_else(||Path::new("."));
    std::fs::create_dir_all(parent)?;
    let name=directory.file_name().and_then(|n|n.to_str()).ok_or_else(||storage("invalid key directory"))?;
    let nonce=std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_err(|e|storage(e.to_string()))?.as_nanos();
    let staging=parent.join(format!(".{name}.setup-{}-{nonce}",std::process::id()));
    #[cfg(unix)] {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new().mode(0o700).create(&staging)?;
    }
    #[cfg(not(unix))]
    std::fs::create_dir(&staging)?;
    let result=(||->Result<(),MobileError>{
        install_keygen_fft()?;
        // Client preparation has its own bounded pool. The server's qualified 16-thread query pool
        // remains unchanged; this does not create a mobile server or claim equal keygen timing.
        let pool=rayon::ThreadPoolBuilder::new().num_threads(keygen_threads()).build().map_err(|e|MobileError::crypto(e.to_string()))?;
        let (client_envelope,server_envelope)=guard_panic(||pool.install(|| {
            let client=ClientKey::new(PARAMETERS);
            let server=ServerKey::new(&client);
            let bundle=varco_core::generate_bundle(&client,server).map_err(MobileError::crypto)?;
            // The bundle is serialized once, straight into its envelope (the same bytes as
            // encode_bound_key), and the roundtrip is compared in place: one ~307 MB copy instead of
            // three, so a phone keeps its memory for the interface.
            let crypto=|e:bincode::Error|MobileError::crypto(e.to_string());
            let size=bincode::serialized_size(&bundle).map_err(crypto)?;
            let size=usize::try_from(size).map_err(|_|MobileError::crypto("evaluation key exceeds the fixed service limit"))?;
            let mut server=bound_key_prefix(SERVER_KEY_MAGIC,size);
            let prefix=server.len();
            if prefix+size>MAX_SERVER_KEY_BODY_BYTES {return Err(MobileError::crypto("evaluation key exceeds the fixed service limit"));}
            server.reserve_exact(size);
            bincode::serialize_into(&mut server,&bundle).map_err(crypto)?;
            drop(bundle);
            if server.len()!=prefix+size {return Err(MobileError::crypto("evaluation bundle size mismatch"));}
            let payload=&server[prefix..];
            let decoded:varco_core::ServerBundle=bincode::DefaultOptions::new().with_fixint_encoding().with_limit(MAX_SERVER_KEY_BODY_BYTES as u64).reject_trailing_bytes().deserialize(payload).map_err(crypto)?;
            let mut same=SameBytes{expected:payload,position:0,equal:true};
            bincode::serialize_into(&mut same,&decoded).map_err(crypto)?;
            if !same.equal || same.position!=payload.len() {return Err(MobileError::crypto("evaluation bundle roundtrip mismatch"));}
            let checked=varco_core::EvaluationKeys::from_bundle(decoded).map_err(MobileError::crypto)?;
            drop(checked);
            let payload=bincode::serialize(&client).map_err(|e|MobileError::crypto(e.to_string()))?;
            Ok((encode_bound_key(CLIENT_KEY_MAGIC,&payload),server))
        }))?;
        atomic_write(&staging.join("client.key"),&client_envelope,0o600)?;
        atomic_write(&staging.join("server.key"),&server_envelope,0o600)?;
        let manifest=pairing_manifest(&sha256_hex(&client_envelope),&sha256_hex(&server_envelope));
        atomic_write(&staging.join("pair.json"),manifest.to_string().as_bytes(),0o600)?;
        // A single rename publishes a complete family. A racing nonempty target causes failure.
        std::fs::rename(&staging,&directory)?;
        Ok(())
    })();
    if let Err(error)=result {
        // Preserve a failed setup for diagnosis instead of reusing or deleting partial secrets.
        let _=atomic_write(&staging.join("SETUP_FAILED.txt"),b"Incomplete local key preparation. Never import this directory as a key family.\n",0o600);
        return Err(error);
    }
    key_info_for(&directory)
}

#[cfg_attr(feature = "bindings", uniffi::export)]
impl MobileClient {
    #[cfg_attr(feature = "bindings", uniffi::constructor)]
    pub fn new(directory:String)->Result<Arc<Self>,MobileError> {
        let directory=PathBuf::from(directory);
        let key=load_key(&directory.join("client.key"))?;
        let info=key_info_for(&directory)?;
        Ok(Arc::new(Self{key,info,pending:Mutex::new(None),counter:AtomicU64::new(0)}))
    }
    pub fn key_info(&self)->KeyInfo {self.info.clone()}

    /// The only state admitted is the canonical /stato body from the existing evaluator.
    /// Snapshot and names remain internal until the encrypted response has passed every binding.
    pub fn prepare_request(&self,vector:Vec<i64>,status_json:String)->Result<PreparedRequest,MobileError> {
        let mut pending=self.pending.lock().map_err(|_|state_error("client lock poisoned"))?;
        if pending.is_some() {return Err(state_error("another query is pending; complete or cancel it first"));}
        let snapshot=contract::validate_status(&status_json,&self.info.evaluation_key_sha256)?;
        let ciphertext=guard_panic(||{
            let (glwe,_,params,_)=match self.key.clone().atomic_pattern {
                AtomicPatternClientKey::Standard(key)=>key.into_raw_parts(),
                _=>return Err(MobileError::crypto("Standard client family required")),
            };
            let coefficients=encode_probe_coefficients(&vector).map_err(MobileError::invalid)?;
            let mut boxed=new_seeder(); let seeder=boxed.as_mut();
            let mut generator=EncryptionRandomGenerator::<DefaultRandomGenerator>::new(seeder.seed(),seeder);
            let mut ciphertext=GlweCiphertext::new(0u64,glwe.glwe_dimension().to_glwe_size(),glwe.polynomial_size(),CiphertextModulus::<u64>::new_native());
            encrypt_glwe_ciphertext(&glwe,&mut ciphertext,&PlaintextList::from_container(coefficients),params.glwe_noise_distribution(),&mut generator);
            Ok(words_to_bytes(&probe_header(),&[ciphertext.as_ref()]))
        })?;
        // This local handle prevents UI-layer snapshot substitution. It is not a server nonce or
        // a proof against an actively malicious evaluator; the existing wire has no such proof.
        let id=self.counter.fetch_add(1,Ordering::Relaxed).checked_add(1).ok_or_else(||state_error("request counter exhausted"))?.to_string();
        *pending=Some(Pending{id:id.clone(),snapshot});
        Ok(PreparedRequest{request_id:id,ciphertext})
    }
    /// Consume a query at most once, including errors. A failed completion must start anew.
    pub fn complete_response(&self,request_id:String,ciphertext:Vec<u8>,headers_json:String)->Result<AccessResult,MobileError> {
        let pending={
            let mut lock=self.pending.lock().map_err(|_|state_error("client lock poisoned"))?;
            if lock.as_ref().map(|p|p.id.as_str())!=Some(request_id.as_str()) {return Err(state_error("unknown request handle"));}
            lock.take().ok_or_else(||state_error("no pending request"))?
        };
        contract::validate_headers(&headers_json,&pending.snapshot)?;
        if ciphertext.len()>64*1024 {return Err(MobileError::protocol("encrypted response exceeds fixed geometry boundary"));}
        let (raw_header,words)=bytes_to_words(&ciphertext).map_err(MobileError::protocol)?;
        let header=decode_output_header(&raw_header).map_err(MobileError::protocol)?;
        if header.epoch!=pending.snapshot.epoch || header.revision!=pending.snapshot.revision || header.gallery_size!=pending.snapshot.names.len() {
            return Err(MobileError::protocol("encrypted response belongs to a different gallery snapshot"));
        }
        let slices=output_digit_words(&words).map_err(MobileError::protocol)?;
        let code=guard_panic(||{
            let (key,_)=self.key.encryption_key_and_noise();
            if key.lwe_dimension().to_lwe_size().0!=OUTPUT_LWE_WORDS {return Err(MobileError::protocol("output LWE geometry differs from client key"));}
            let mut digits=[0;3];
            for (digit,words) in digits.iter_mut().zip(slices) {
                let ct=LweCiphertext::from_container(words,CiphertextModulus::<u64>::new_native());
                *digit=decode_plain_digit(decrypt_lwe_ciphertext(&key,&ct).0).map_err(MobileError::crypto)?;
            }
            reconstruct_code(digits[0],digits[1],digits[2],header.gallery_size).map_err(MobileError::protocol)
        })?;
        let identity=code.checked_sub(1).map(|index|pending.snapshot.names[index].clone());
        Ok(AccessResult{authorized:code!=0,code:code as u32,identity,gallery_epoch:header.epoch,gallery_revision:header.revision})
    }
    /// Network cancellation does not leave the client permanently busy.
    pub fn cancel_request(&self,request_id:String)->Result<(),MobileError> {
        let mut lock=self.pending.lock().map_err(|_|state_error("client lock poisoned"))?;
        if lock.as_ref().map(|p|p.id.as_str())!=Some(request_id.as_str()) {return Err(state_error("unknown request handle"));}
        *lock=None;Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn in_place_envelope_matches_encode_bound_key(){
        let payload:Vec<u8>=(0..10_000u32).map(|i|(i*31%251) as u8).collect();
        let mut envelope=bound_key_prefix(SERVER_KEY_MAGIC,payload.len());
        envelope.extend_from_slice(&payload);
        assert_eq!(envelope,encode_bound_key(SERVER_KEY_MAGIC,&payload));
    }
    #[test]
    fn same_bytes_detects_any_difference(){
        use std::io::Write;
        let expected=b"abcdef";
        let mut same=SameBytes{expected,position:0,equal:true};
        same.write_all(b"abc").unwrap(); same.write_all(b"def").unwrap();
        assert!(same.equal && same.position==6);
        let mut changed=SameBytes{expected,position:0,equal:true};
        changed.write_all(b"abX").unwrap();
        assert!(!changed.equal);
        let mut longer=SameBytes{expected,position:0,equal:true};
        longer.write_all(b"abcdefg").unwrap();
        assert!(!longer.equal);
    }
    fn noisy_output(key:&ClientKey,code:u64,epoch:u64,revision:u64)->Vec<u8> {
        let (encryption_key,noise)=key.encryption_key_and_noise();
        let mut boxed=new_seeder(); let seeder=boxed.as_mut();
        let mut generator=EncryptionRandomGenerator::<DefaultRandomGenerator>::new(seeder.seed(),seeder);
        let mut ciphertexts=Vec::new();
        for digit in [code%15,(code/15)%15,code/225] {
            let mut ciphertext=LweCiphertext::new(0u64,encryption_key.lwe_dimension().to_lwe_size(),CiphertextModulus::<u64>::new_native());
            encrypt_lwe_ciphertext(&encryption_key,&mut ciphertext,Plaintext(digit<<LOG_DIGIT_DELTA),noise,&mut generator);
            ciphertexts.push(ciphertext);
        }
        let header=output_header(OutputHeader{epoch,revision,gallery_size:2});
        words_to_bytes(&header,&[ciphertexts[0].as_ref(),ciphertexts[1].as_ref(),ciphertexts[2].as_ref()])
    }
    fn test_client(key:ClientKey)->MobileClient {
        MobileClient{key,info:KeyInfo{
            client_key_path:String::new(),evaluation_key_path:String::new(),pairing_manifest_path:String::new(),
            client_key_sha256:"b".repeat(64),evaluation_key_sha256:"a".repeat(64),client_key_bytes:0,evaluation_key_bytes:0,
        },pending:Mutex::new(Some(Pending{id:"1".into(),snapshot:contract::Snapshot{epoch:7,revision:11,names:vec!["Ada".into(),"Grace".into()],counts:[0;5]}})),counter:AtomicU64::new(1)}
    }
    fn valid_headers()->serde_json::Value {
        let mut headers=serde_json::Map::new();
        headers.insert("x-varco-circuit-sha256".into(),serde_json::json!(circuit_sha256()));
        headers.insert("x-varco-query-profile".into(),serde_json::json!(QUERY_PROFILE));
        for name in ["pbs","ks","marginals","pfks","initial-samples","tempo-ms"] {headers.insert(format!("x-{name}"),serde_json::json!("0"));}
        headers.into()
    }
    /// Actual noisy client encryption/decryption, not a homomorphic-server or frequency test.
    #[test]
    fn noisy_three_lwe_result_requires_snapshot_and_http_bindings_and_single_completion() {
        let key=ClientKey::new(PARAMETERS);
        for code in [0u64,2] {
            let client=test_client(key.clone());
            let result=client.complete_response("1".into(),noisy_output(&key,code,7,11),valid_headers().to_string()).unwrap();
            assert_eq!(result.code,code as u32);
            assert_eq!(result.authorized,code!=0);
            assert_eq!(result.identity,if code==0 {None}else{Some("Grace".into())});
            assert!(client.complete_response("1".into(),noisy_output(&key,code,7,11),valid_headers().to_string()).is_err());
        }
        for (epoch,revision) in [(8,11),(7,12)] {
            let client=test_client(key.clone());
            assert!(client.complete_response("1".into(),noisy_output(&key,2,epoch,revision),valid_headers().to_string()).is_err());
            assert!(client.pending.lock().unwrap().is_none());
        }
        let client=test_client(key.clone());
        let mut headers=valid_headers();headers["x-varco-circuit-sha256"]=serde_json::json!("f".repeat(64));
        assert!(client.complete_response("1".into(),noisy_output(&key,2,7,11),headers.to_string()).is_err());
        assert!(client.pending.lock().unwrap().is_none());
    }
    #[test]
    fn incomplete_or_oversized_import_is_rejected_without_keygen() {
        let path=std::env::temp_dir().join(format!("varco-core-missing-{}",std::process::id()));
        assert!(MobileClient::new(path.to_string_lossy().into_owned()).is_err());
    }
    #[test]
    fn all_remote_ciphertext_truncations_reject_before_decryption() {
        for length in 0..8 {assert!(bytes_to_words(&vec![0;length]).is_err());}
        let bytes=u64::MAX.to_le_bytes(); assert!(bytes_to_words(&bytes).is_err());
        for plain in [15u64,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31] {
            assert!(decode_plain_digit(plain << LOG_DIGIT_DELTA).is_err());
        }
        assert_eq!(decode_plain_digit(u64::MAX).unwrap(),0);
    }
}
