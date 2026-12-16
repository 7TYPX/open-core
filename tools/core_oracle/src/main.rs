// SPDX-License-Identifier: MIT
// 7TYPX core_oracle: Bitcoin Core 26.0 libbitcoinconsensus as a line-oriented oracle.
//
// stdin line:  <tx_hex> <input_index> <flags> <spk_hex:amount,spk_hex:amount,...>
//              or the single word VERSION
// stdout line: OK | ERR <libbitcoinconsensus error> | BADLINE <reason> | VERSION <text>
//
// With VERIFY_TAPROOT set, all spent outputs are passed
// (bitcoinconsensus_verify_script_with_spent_outputs); otherwise only the spent output's amount
// (bitcoinconsensus_verify_script_with_amount). Malformed input lines never panic: they answer BADLINE.
use std::io::{self, BufRead, Write};

fn parse_prev(s: &str) -> Result<Vec<(Vec<u8>, i64)>, String> {
    s.split(',')
        .map(|item| {
            let (spk, amt) = item.split_once(':').ok_or("prevout without ':'")?;
            let spk = hex::decode(spk).map_err(|e| format!("prevout hex: {e}"))?;
            let amt = amt.parse::<i64>().map_err(|e| format!("prevout amount: {e}"))?;
            Ok((spk, amt))
        })
        .collect()
}

fn answer(line: &str) -> String {
    if line == "VERSION" {
        return format!("VERSION core_oracle {} libbitcoinconsensus-api {}", env!("CARGO_PKG_VERSION"),
                       bitcoinconsensus::version());
    }
    let p: Vec<&str> = line.split(' ').collect();
    if p.len() != 4 {
        return "BADLINE fields".into();
    }
    let tx = match hex::decode(p[0]) { Ok(t) => t, Err(_) => return "BADLINE tx hex".into() };
    let idx: usize = match p[1].parse() { Ok(i) => i, Err(_) => return "BADLINE index".into() };
    let flags: u32 = match p[2].parse() { Ok(f) => f, Err(_) => return "BADLINE flags".into() };
    let prev = match parse_prev(p[3]) { Ok(v) => v, Err(e) => return format!("BADLINE {e}") };
    if idx >= prev.len() {
        return "BADLINE index out of range".into();
    }
    // Core asserts (aborts) on WITNESS without P2SH; refuse instead of crashing the oracle.
    if flags & bitcoinconsensus::VERIFY_WITNESS != 0 && flags & bitcoinconsensus::VERIFY_P2SH == 0 {
        return "BADLINE WITNESS without P2SH".into();
    }
    let utxos: Vec<bitcoinconsensus::Utxo> = prev
        .iter()
        .map(|(s, v)| bitcoinconsensus::Utxo { script_pubkey: s.as_ptr(), script_pubkey_len: s.len() as u32, value: *v })
        .collect();
    let (spk, amt) = &prev[idx];
    let all = flags & bitcoinconsensus::VERIFY_TAPROOT != 0;
    match bitcoinconsensus::verify_with_flags(spk, *amt as u64, &tx, if all { Some(&utxos) } else { None }, idx, flags) {
        Ok(()) => "OK".into(),
        Err(e) => format!("ERR {e:?}"),
    }
}

fn main() {
    let stdin = io::stdin();
    let mut out = io::BufWriter::new(io::stdout());
    for line in stdin.lock().lines() {
        let Ok(line) = line else { break };
        if writeln!(out, "{}", answer(line.trim_end())).and_then(|_| out.flush()).is_err() {
            break;
        }
    }
}
