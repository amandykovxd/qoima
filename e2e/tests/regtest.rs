//! End-to-end test against Bitcoin Core on regtest.
//!
//! Bitcoin Core watches our account through the exported descriptors,
//! builds a PSBT with `walletcreatefundedpsbt`, qoima reviews and signs it,
//! and Core finalizes, accepts, broadcasts and mines the transaction.
//!
//! Regtest only: the node is local, the coins are mined in the test and
//! worthless. The `bitcoind` binary comes from `BITCOIND_EXE` or is
//! downloaded and checked against Bitcoin Core's SHA256SUMS by corepc-node.

use corepc_node::serde_json::{Value, json};
use corepc_node::{Client, Conf, Node};
use qoima_core::account::{Account, Chain};
use qoima_core::bip39::Mnemonic;
use qoima_core::network::Network;
use qoima_core::psbt::Psbt;
use qoima_core::review::{self, Destination, Owner, Warning};
use qoima_core::{address, descriptor};

fn start() -> Node {
    let exe = corepc_node::exe_path().expect("bitcoind: set BITCOIND_EXE or build with the download feature");
    let mut conf = Conf::default();
    conf.wallet = Some("miner".to_string());
    let node = Node::with_conf(exe, &conf).expect("start bitcoind");
    let info: Value = node.client.call("getblockchaininfo", &[]).unwrap();
    assert_eq!(info["chain"], "regtest", "refusing to run anywhere but regtest");
    let net: Value = node.client.call("getnetworkinfo", &[]).unwrap();
    eprintln!("QOIMA-E2E|node|{}", net["subversion"].as_str().unwrap());
    node
}

fn wallet(node: &Node, name: &str) -> Client {
    Client::new_with_auth(
        &node.rpc_url_with_wallet(name),
        corepc_client::client_sync::Auth::CookieFile(node.params.cookie_file.clone()),
    )
    .unwrap()
}

fn call(c: &Client, method: &str, args: &[Value]) -> Value {
    c.call(method, args).unwrap_or_else(|e| panic!("{method}: {e}"))
}

/// `[{address: btc}]`, the outputs argument of `walletcreatefundedpsbt`.
fn pay(addr: &str, btc: f64) -> Value {
    let mut m = corepc_node::serde_json::Map::new();
    m.insert(addr.to_string(), json!(btc));
    Value::Array(vec![Value::Object(m)])
}

fn sats(v: &Value) -> u64 {
    (v.as_f64().unwrap() * 1e8).round() as u64
}

fn account() -> Account {
    let seed = Mnemonic::from_entropy(&[0x42; 16]).unwrap().to_seed("").unwrap();
    Account::from_seed(&seed.0, Network::Regtest, 0).unwrap()
}

/// Creates a watch-only descriptor wallet for `acct`, checks that Core
/// derives the same addresses, and funds it with 1.0 and 0.5 BTC.
fn setup(node: &Node, acct: &Account) -> (Client, Client) {
    let w = acct.watch_only();
    let miner = wallet(node, "miner");
    for (desc, _) in
        [(w.descriptor(Chain::Receive), 0), (w.descriptor(Chain::Change), 1), (w.multipath_descriptor(), 2)]
    {
        let (body, ours) = desc.split_once('#').unwrap();
        let info = call(&node.client, "getdescriptorinfo", &[json!(body)]);
        assert_eq!(info["checksum"], ours, "{desc}");
        assert!(descriptor::verify(&desc));
    }
    call(&node.client, "createwallet", &[json!("qoima"), json!(true), json!(true)]);
    let watch = wallet(node, "qoima");
    let req = json!([
        {"desc": w.descriptor(Chain::Receive), "active": true, "internal": false, "timestamp": "now", "range": [0, 99]},
        {"desc": w.descriptor(Chain::Change), "active": true, "internal": true, "timestamp": "now", "range": [0, 99]},
    ]);
    let res = call(&watch, "importdescriptors", &[req]);
    assert!(res.as_array().unwrap().iter().all(|r| r["success"] == true), "{res}");
    for i in 0..3 {
        assert_eq!(call(&watch, "getnewaddress", &[json!(""), json!("bech32")]), w.address(Chain::Receive, i).unwrap());
    }
    assert_eq!(call(&watch, "getrawchangeaddress", &[json!("bech32")]), w.address(Chain::Change, 0).unwrap());

    let mine_to = call(&miner, "getnewaddress", &[]);
    call(&node.client, "generatetoaddress", &[json!(101), mine_to.clone()]);
    call(&miner, "sendtoaddress", &[json!(w.address(Chain::Receive, 0).unwrap()), json!(1.0)]);
    call(&miner, "sendtoaddress", &[json!(w.address(Chain::Receive, 1).unwrap()), json!(0.5)]);
    call(&node.client, "generatetoaddress", &[json!(1), mine_to]);
    assert_eq!(sats(&call(&watch, "getbalance", &[])), 150_000_000);
    (miner, watch)
}

#[test]
fn core_builds_qoima_signs_core_broadcasts() {
    let node = start();
    let acct = account();
    let w = acct.watch_only();
    let (miner, watch) = setup(&node, &acct);

    // Pay 1.2 BTC to a Taproot address of the miner wallet (Bech32m), so
    // both coins have to be spent.
    let dest = call(&miner, "getnewaddress", &[json!(""), json!("bech32m")]);
    let dest = dest.as_str().unwrap();
    let funded = call(
        &watch,
        "walletcreatefundedpsbt",
        &[json!([]), pay(dest, 1.2), json!(0), json!({"fee_rate": 5, "change_type": "bech32"}), json!(true)],
    );
    let psbt = Psbt::from_base64(funded["psbt"].as_str().unwrap()).unwrap();

    let r = review::review(psbt, w).unwrap();
    assert!(r.warnings.is_empty(), "{:?}", r.warnings);
    assert_eq!(r.fee, sats(&funded["fee"]));
    assert!(r.fee_rate.abs_diff(5_000) <= 100, "fee rate {} sat/kvB", r.fee_rate);
    assert_eq!(r.outputs.len(), 2);
    let pay = r.outputs.iter().find(|o| o.owner == Owner::External).unwrap();
    assert_eq!(pay.destination, Destination::Address(dest.to_string()));
    assert_eq!(pay.amount, 120_000_000);
    let change = r.outputs.iter().find(|o| matches!(o.owner, Owner::Change(_))).unwrap();
    assert_eq!(r.outputs[funded["changepos"].as_u64().unwrap() as usize], *change);
    assert_eq!(r.total_in, r.total_external + r.total_change + r.fee);
    let txid = r.txid.to_hex();
    let (r_fee, r_vsize, r_rate) = (r.fee, r.vsize, r.fee_rate);

    let signed = r.approve().sign(&acct).unwrap();
    let fin = call(&node.client, "finalizepsbt", &[json!(signed.to_base64())]);
    assert_eq!(fin["complete"], true, "{fin}");
    let accept = call(&node.client, "testmempoolaccept", &[json!([fin["hex"].clone()])]);
    assert_eq!(accept[0]["allowed"], true, "{accept}");
    // The review's size is an upper bound: each signature counted as 72
    // bytes, so at most one weight unit too many per input.
    let vsize = call(&node.client, "decoderawtransaction", &[fin["hex"].clone()])["vsize"].as_u64().unwrap();
    let n_in = signed.inputs.len() as u64;
    assert_eq!(n_in, 2);
    assert!(r_vsize >= vsize && r_vsize <= vsize + n_in, "estimate {r_vsize}, actual {vsize}");
    eprintln!(
        "QOIMA-E2E|signed|inputs={n_in}|outputs=2|fee={r_fee}|vsize_estimate={r_vsize}|vsize={vsize}|fee_rate_shown={r_rate}"
    );
    assert_eq!(call(&node.client, "sendrawtransaction", &[fin["hex"].clone()]), txid);
    let mine_to = call(&miner, "getnewaddress", &[]);
    call(&node.client, "generatetoaddress", &[json!(1), mine_to]);

    let tx = call(&watch, "gettransaction", &[json!(txid)]);
    assert_eq!(tx["confirmations"], 1);
    assert_eq!(sats(&call(&watch, "getbalance", &[])), 150_000_000 - 120_000_000 - sats(&funded["fee"]));
    assert_eq!(sats(&call(&miner, "getreceivedbyaddress", &[json!(dest)])), 120_000_000);
    eprintln!("QOIMA-E2E|confirmed|txid={txid}|balance_ok=1");
}

#[test]
fn foreign_change_from_core_is_external() {
    let node = start();
    let acct = account();
    let w = acct.watch_only();
    let (miner, watch) = setup(&node, &acct);

    let dest = call(&miner, "getnewaddress", &[json!(""), json!("bech32")]);
    let foreign = call(&miner, "getnewaddress", &[json!(""), json!("bech32")]);
    let foreign = foreign.as_str().unwrap();
    let funded = call(
        &watch,
        "walletcreatefundedpsbt",
        &[
            json!([]),
            pay(dest.as_str().unwrap(), 0.3),
            json!(0),
            json!({"fee_rate": 5, "changeAddress": foreign}),
            json!(true),
        ],
    );
    let mut psbt = Psbt::from_base64(funded["psbt"].as_str().unwrap()).unwrap();
    let r = review::review(psbt.clone(), w).unwrap();
    assert!(r.outputs.iter().all(|o| o.owner == Owner::External));
    assert_eq!(r.total_change, 0);
    assert!(r.warnings.is_empty());

    // Now the host lies: it labels the foreign change with our change path.
    let pos = funded["changepos"].as_u64().unwrap() as usize;
    let foreign_spk = address::to_script(foreign, Network::Regtest).unwrap();
    assert_eq!(psbt.unsigned_tx.outputs[pos].script_pubkey, foreign_spk);
    psbt.outputs[pos]
        .bip32_derivation
        .push((w.public_key(Chain::Change, 0).unwrap().serialize().to_vec(), w.key_source(Chain::Change, 0).unwrap()));
    let r = review::review(psbt, w).unwrap();
    assert_eq!(r.outputs[pos].owner, Owner::External);
    assert_eq!(r.outputs[pos].destination, Destination::Address(foreign.to_string()));
    assert_eq!(r.warnings, vec![Warning::FalseOwnershipClaim { output: pos }]);
    eprintln!("QOIMA-E2E|foreign_change|shown_external=1|warning=FalseOwnershipClaim");
}
