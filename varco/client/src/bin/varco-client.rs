//! Command-line harness of the trusted client for local integration tests.
//! Native apps provide HTTPS transport; this harness only talks to loopback.
use std::{env,fs,io::{Read,Write},net::TcpStream,path::Path};
use varco_client::{generate_keypair,MobileClient};

fn request(base:&str,path:&str,token:&str,body:Option<&[u8]>)->Result<(Vec<u8>,serde_json::Value),Box<dyn std::error::Error>> {
    let host=base.strip_prefix("http://").ok_or("local harness requires http://127.0.0.1:PORT; native apps use HTTPS")?.trim_end_matches('/');
    let (address,port)=host.rsplit_once(':').ok_or("explicit loopback port required")?;
    if !["127.0.0.1","localhost"].contains(&address) {return Err("local harness refuses remote cleartext connections".into());}
    let port:u16=port.parse()?;
    if token.bytes().any(|c|c==b'\r'||c==b'\n') {return Err("invalid token".into());}
    let mut stream=TcpStream::connect((address,port))?;
    stream.set_read_timeout(Some(std::time::Duration::from_secs(600)))?;
    let method=if body.is_some() {"POST"}else{"GET"};
    write!(stream,"{method} {path} HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer {token}\r\nConnection: close\r\nContent-Length: {}\r\nContent-Type: application/octet-stream\r\n\r\n",body.map_or(0,|b|b.len()))?;
    if let Some(bytes)=body {stream.write_all(bytes)?;} stream.flush()?;
    let mut response=Vec::new();stream.read_to_end(&mut response)?;
    let split=response.windows(4).position(|w|w==b"\r\n\r\n").ok_or("invalid HTTP response framing")?;
    let header=std::str::from_utf8(&response[..split])?;
    let mut lines=header.split("\r\n");
    let status=lines.next().ok_or("missing HTTP status")?.split_whitespace().nth(1).ok_or("bad HTTP status")?.parse::<u16>()?;
    let mut headers=serde_json::Map::new();
    for line in lines {
        let (key,value)=line.split_once(':').ok_or("bad HTTP header")?;
        if headers.insert(key.to_ascii_lowercase(),serde_json::Value::String(value.trim().into())).is_some() {return Err("duplicate response header".into());}
    }
    if headers.contains_key("transfer-encoding") {return Err("local harness requires content-length framing".into());}
    let bytes=response[split+4..].to_vec();
    let length=headers.get("content-length").and_then(|v|v.as_str()).ok_or("missing content-length")?.parse::<usize>()?;
    if length!=bytes.len() {return Err("response content-length mismatch".into());}
    if !(200..300).contains(&status) {return Err(format!("server HTTP {status}: {}",String::from_utf8_lossy(&bytes)).into());}
    Ok((bytes,headers.into()))
}
fn main()->Result<(),Box<dyn std::error::Error>> {
    let args:Vec<String>=env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("protocol") if args.len()==2=>println!("{}",varco_client::protocol_info_json()),
        Some("keygen") if args.len()==3=>{
            let key=generate_keypair(args[2].clone())?;
            println!("{}",serde_json::json!({"evaluation_key_sha256":key.evaluation_key_sha256,"client_key_bytes":key.client_key_bytes,"evaluation_key_bytes":key.evaluation_key_bytes}));
        }
        Some("roundtrip") if args.len()==5=>{
            let directory=&args[2];let base=&args[3];
            let token=env::var("VARCO_TOKEN").unwrap_or_default();
            let vector:Vec<i64>=serde_json::from_str(&fs::read_to_string(&args[4])?)?;
            let client=MobileClient::new(directory.clone())?;
            let (status,_)=request(base,"/stato",&token,None)?;
            let status:serde_json::Value=serde_json::from_slice(&status)?;
            if status["chiave_sha256"].as_str()!=Some(client.key_info().evaluation_key_sha256.as_str()) {
                let key=fs::read(Path::new(directory).join("server.key"))?;
                request(base,"/chiave",&token,Some(&key))?;
            }
            let (status,_)=request(base,"/stato",&token,None)?;
            let prepared=client.prepare_request(vector,String::from_utf8(status)?)?;
            let response=request(base,"/varco",&token,Some(&prepared.ciphertext));
            let (ciphertext,headers)=match response {Ok(value)=>value,Err(error)=>{client.cancel_request(prepared.request_id)?;return Err(error);}};
            let result=client.complete_response(prepared.request_id,ciphertext,headers.to_string())?;
            println!("{}",serde_json::json!({"authorized":result.authorized,"code":result.code,"identity":result.identity,"gallery_epoch":result.gallery_epoch,"gallery_revision":result.gallery_revision}));
        }
        _=>return Err("usage: varco-client protocol | keygen DIRECTORY | roundtrip DIRECTORY http://127.0.0.1:PORT VECTOR.json (bearer token in VARCO_TOKEN, optional)".into()),
    }
    Ok(())
}
