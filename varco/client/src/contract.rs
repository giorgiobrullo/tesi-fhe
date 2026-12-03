//! Checks of the server status and response headers against the compiled contract,
//! including an independent derivation of the operation ledger.
use crate::{strict_json, MobileError};
use serde_json::{json, Value};

#[derive(Clone, Debug)]
pub(crate) struct Snapshot {
    pub epoch: u64,
    pub revision: u64,
    pub names: Vec<String>,
    pub counts: [u64; 5],
}
const COUNTS: [&str; 5] = ["br", "ks", "marginals", "pfks", "initial_samples"];
fn reject(message: impl Into<String>) -> MobileError { MobileError::protocol(message) }
fn require(condition: bool, message: &str) -> Result<(), MobileError> {
    if condition { Ok(()) } else { Err(reject(message)) }
}
fn same(got: &Value, expected: &Value, label: &str) -> Result<(), MobileError> {
    require(got == expected, &format!("{label} differs from the compiled contract"))
}
fn uint(value: &Value, label: &str, lower: u64, upper: u64) -> Result<u64, MobileError> {
    value.as_u64().filter(|n| (lower..=upper).contains(n)).ok_or_else(|| reject(format!("invalid integer {label}")))
}
fn sint(value: &Value, label: &str) -> Result<i64, MobileError> {
    value.as_i64().ok_or_else(|| reject(format!("invalid signed integer {label}")))
}
fn domain(value: &Value, name: &str) -> Result<(i64, i64, u64), MobileError> {
    let fields = value.as_object().ok_or_else(|| reject(format!("invalid {name}")))?;
    require(fields.len() == 3 && ["l","u","larghezza"].iter().all(|k|fields.contains_key(*k)), "incomplete score domain")?;
    let low=sint(&value["l"],name)?; let high=sint(&value["u"],name)?;
    let width=uint(&value["larghezza"],name,1,4096)?;
    require(i128::from(high)-i128::from(low)+1==i128::from(width), "inconsistent score domain width")?;
    Ok((low,high,width))
}
pub(crate) fn valid_fingerprint(value: &str) -> bool {
    value.len()==64 && value.bytes().all(|c|c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}
pub(crate) fn validate_status(raw: &str, expected_key: &str) -> Result<Snapshot, MobileError> {
    let state=strict_json::parse(raw)?;
    require(state.is_object(), "status must be a JSON object")?;
    let size=uint(&state["iscritti"],"iscritti",1,varco_wire::MAX_GALLERY_SIZE as u64)? as usize;
    let epoch=uint(&state["epoch"],"epoch",0,u64::MAX)?;
    let revision=uint(&state["revision"],"revision",0,u64::MAX)?;
    same(&state["dim"],&json!(varco_wire::PROBE_DIM),"dimension")?;
    let names=state["nomi"].as_array().ok_or_else(||reject("missing gallery names"))?;
    require(names.len()==size && names.iter().all(Value::is_string), "invalid gallery name map")?;
    let names:Vec<String>=names.iter().map(|n|n.as_str().unwrap().to_owned()).collect();
    let thresholds=state["soglie"].as_array().ok_or_else(||reject("missing thresholds"))?;
    require(thresholds.len()==size, "threshold count differs from gallery size")?;
    let thresholds:Vec<i64>=thresholds.iter().map(|n|sint(n,"threshold")).collect::<Result<_,_>>()?;
    same(&state["chiave"],&json!(true),"installed evaluation key")?;
    require(valid_fingerprint(expected_key), "invalid local evaluation-key fingerprint")?;
    same(&state["chiave_sha256"],&json!(expected_key),"evaluation-key fingerprint")?;
    same(&state["contratto"],&varco_wire::status_contract(),"contract")?;
    for name in ["dominio","dominio_esecuzione","execution_mode","soglia_uniforme","sentinel_score","conteggi","aligned_fast_path"] {
        require(state.get(name).is_some(), &format!("public plan missing {name}"))?;
    }
    let aligned=state["aligned_fast_path"].as_bool().ok_or_else(||reject("alignment flag is not boolean"))?;
    let cauchy=domain(&state["dominio"],"Cauchy domain")?;
    let execution=domain(&state["dominio_esecuzione"],"execution domain")?;
    require(execution.0<=cauchy.0 && execution.1>=cauchy.1,"execution domain does not cover Cauchy domain")?;
    let mode=state["execution_mode"].as_str().ok_or_else(||reject("missing execution mode"))?;
    let mixed=mode=="mixed_winner_threshold";
    if mixed {
        require(state["soglia_uniforme"].is_null() && !aligned && thresholds.iter().any(|t|*t!=thresholds[0]),"inconsistent mixed plan")?;
        require(execution==cauchy,"mixed execution domain differs from Cauchy domain")?;
    } else {
        let uniform=sint(&state["soglia_uniforme"],"uniform threshold")?;
        require(thresholds.iter().all(|t|*t==uniform),"uniform plan has unequal thresholds")?;
        if aligned {
            require(mode=="uniform_sentinel" && i128::from(execution.0)==i128::from(uniform)-1023 && execution.1==cauchy.1,"inconsistent aligned public plan")?;
            same(&state["sentinel_score"],&json!(1024),"aligned sentinel")?;
        } else {
            require(execution==cauchy,"uniform domain differs from Cauchy domain")?;
            match mode {
                "uniform_all_reject"=>require(uniform<execution.0,"inconsistent public rejection")?,
                "uniform_all_accept"=>require(uniform>=execution.1,"inconsistent public acceptance")?,
                "uniform_sentinel"=>require(execution.0<=uniform && uniform<execution.1,"sentinel threshold outside execution domain")?,
                _=>return Err(reject("unknown public execution mode")),
            }
        }
    }
    if mode=="uniform_sentinel" {
        let sentinel=uint(&state["sentinel_score"],"sentinel",1,4095)?;
        require(i128::from(sentinel)==i128::from(sint(&state["soglia_uniforme"],"threshold")?)-i128::from(execution.0)+1,"inconsistent sentinel normalization")?;
    } else { require(state["sentinel_score"].is_null(),"unexpected sentinel")?; }
    let wanted=operation_counts(size,mode,&thresholds,execution.0,execution.1)?;
    let counts=state["conteggi"].as_object().ok_or_else(||reject("missing public counts"))?;
    require(counts.len()==5,"incomplete public counts")?;
    for (index,name) in COUNTS.iter().enumerate() {
        same(counts.get(*name).unwrap_or(&Value::Null),&json!(wanted[index]),&format!("counts.{name}"))?;
    }
    Ok(Snapshot{epoch,revision,names,counts:wanted})
}

// Intentional duplicate of varco_core::operation_counts, written as the original baseline
// formula minus the public savings: the client checks the ledger the server reports without
// trusting the server's code. tools/oracle/reference.json pins the values of both.
fn operation_counts(size:usize, mode:&str, thresholds:&[i64], low:i64, high:i64)->Result<[u64;5],MobileError> {
    let n=size as i64;
    let mut counts=match mode {
        "mixed_winner_threshold"=>[13*n-1,9*n,19*n-3,9*n-3,n],
        "uniform_all_reject"=>return Ok([0;5]),
        "uniform_sentinel"|"uniform_all_accept"=>{let merges=if mode=="uniform_sentinel" {n}else{n-1};[6*n+6*merges,4*n+5*merges,6*n+10*merges,6*merges,n]},
        _=>return Err(reject("unknown execution mode")),
    };
    let predicate=i64::from(mode!="uniform_all_accept");
    let removed=(n-1+predicate)*i64::from(size<=224)+3*predicate;
    counts[0]-=predicate+2*n; counts[2]-=removed; counts[3]-=removed;
    let mixed=mode=="mixed_winner_threshold";
    let mut current:Vec<Vec<Option<i64>>>=Vec::with_capacity(size);
    for (index,threshold) in thresholds.iter().enumerate() {
        let id=if mixed && *threshold<low {0}else{index as i64+1};
        let mut lanes=vec![None,None,None,Some(id%15),Some((id/15)%15),Some(id/225)];
        if mixed {
            let normalized=(*threshold).clamp(low,high)-low;
            lanes.extend([Some(normalized>>8),Some((normalized>>4)&15),Some(normalized&15)]);
        }
        current.push(lanes);
    }
    while current.len()>1 {
        let mut following=Vec::new();
        for pair in current.chunks(2) {
            if pair.len()==1 {following.push(pair[0].clone());continue;}
            let known:Vec<Option<i64>>=pair[0].iter().zip(&pair[1]).map(|(a,b)|if a.is_some() && a==b {*a}else{None}).collect();
            let threshold_public=mixed && known[6..9].iter().all(Option::is_some);
            let baseline_payloads=3+if size<=224 {2}else{3}+3*usize::from(mixed && !threshold_public);
            let baseline_rotations=2+usize::from(mixed && !threshold_public);
            let payloads=3+known[3..].iter().filter(|v|v.is_none()).count();
            let rotations=payloads.div_ceil(4);
            require(payloads<=baseline_payloads && rotations<=baseline_rotations,"public ledger exceeds baseline")?;
            counts[0]-=i64::from(threshold_public)+(baseline_rotations-rotations) as i64;
            counts[2]-=3*i64::from(threshold_public)+(baseline_payloads-payloads) as i64;
            counts[3]-=3*i64::from(threshold_public)+(baseline_payloads-payloads) as i64;
            following.push(known);
        }
        current=following;
    }
    require(counts.iter().all(|n|*n>=0),"negative operation ledger")?;
    Ok(counts.map(|n|n as u64))
}

pub(crate) fn validate_headers(raw:&str, snapshot:&Snapshot)->Result<(),MobileError> {
    let value=strict_json::parse(raw)?;
    let headers=value.as_object().ok_or_else(||reject("headers must be an object"))?;
    let mut normalized=std::collections::BTreeMap::new();
    for (key,value) in headers {
        let key=key.to_ascii_lowercase();
        let value=value.as_str().ok_or_else(||reject("HTTP header values must be strings"))?.trim().to_owned();
        require(normalized.insert(key,value).is_none(),"duplicate case-insensitive response header")?;
    }
    let check=|header:&str,wanted:String|->Result<(),MobileError>{
        require(normalized.get(header)==Some(&wanted),&format!("response header {header} differs from request snapshot"))
    };
    check("x-varco-circuit-sha256",varco_wire::circuit_sha256().to_owned())?;
    check("x-varco-query-profile",varco_wire::QUERY_PROFILE.to_owned())?;
    for (index,name) in ["pbs","ks","marginals","pfks","initial-samples"].iter().enumerate() {
        check(&format!("x-{name}"),snapshot.counts[index].to_string())?;
    }
    let duration=normalized.get("x-tempo-ms").ok_or_else(||reject("missing server duration"))?.parse::<f64>().map_err(|_|reject("invalid server duration"))?;
    require(duration.is_finite() && duration>=0.0,"server duration outside finite nonnegative domain")
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_unbound_or_empty_status_before_encryption() {
        let key="a".repeat(64);
        for state in ["{}",r#"{"iscritti":0}"#,r#"{"iscritti":true}"#,r#"{"iscritti":1,"iscritti":2}"#] {
            assert!(validate_status(state,&key).is_err());
        }
    }
    #[test]
    fn independent_ledger_matches_the_oracle_reference() {
        let reference:Value=serde_json::from_str(include_str!("../../tools/oracle/reference.json")).unwrap();
        for case in reference["cases"].as_array().unwrap() {
            let name=case["case"].as_str().unwrap();
            let Some(n)=name.strip_prefix('u').and_then(|rest|rest.split('-').next()).and_then(|n|n.parse::<usize>().ok()) else {continue};
            let counts=&case["counts"];
            let wanted:[u64;5]=["x-pbs","x-ks","x-marginals","x-pfks","x-initial-samples"].map(|h|counts[h].as_str().unwrap().parse().unwrap());
            assert_eq!(operation_counts(n,"uniform_sentinel",&vec![273;n],-937,1959).unwrap(),wanted,"{name}");
        }
    }
    #[test]
    fn public_rejection_has_no_fhe_work() {
        assert_eq!(operation_counts(1,"uniform_all_reject",&[-9999],-100,100).unwrap(),[0;5]);
        assert!(operation_counts(1,"unknown",&[0],-100,100).is_err());
    }
}
