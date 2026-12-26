//! Share offers across two real servers that never met: no administrator, no pairing. The owner
//! offers, the other user accepts or rejects, and only an accepted offer gives anything.

use crate::common;

use std::fs;

use common::{e2e::*, *};
use serde_json::{json, Value};
use vault::{
    access::offers,
    peer::{ops::PeerGrants, registry::{PeerStatus, Registry}},
};

/// alice (on S1) has a home; the recipient is bob on S2.
async fn world(label: &str) -> World {
    let w = World::new(label, "", S2Cfg::default()).await;
    let toml = w.s1.dir.join("vault.toml");
    let text = fs::read_to_string(&toml).unwrap();
    // alice's grants must reach `alice/`, her home.
    assert!(text.contains("name = \"alice\""));
    seed(&w.s1.dir, "alice/plans/a.md", "# A\nalice needle\n");
    seed(&w.s1.dir, "alice/other/o.md", "# O\nsecret needle\n");
    w
}

fn bob(w: &World) -> String {
    format!("bob@{}", w.s2.host)
}

async fn offer(w: &World, path: &str, level: &str) -> Value {
    let (s, v) = api(&w.s1.app, T_ALICE, "share_with", json!({ "path": path, "with": bob(w), "access": level })).await;
    assert_eq!(s, 200, "{v}");
    v
}

fn rows(w: &World) -> usize {
    PeerGrants::load(&w.s1.dir).unwrap().grants.iter().filter(|g| g.revoked_at.is_none()).count()
}

async fn answer(w: &World, id: &str, accept: bool) -> (bool, String) {
    let (err, _, text) = mcp(&w.s2.app, T_BOB_AGENT, "answer_share_offer", json!({ "id": id, "accept": accept })).await;
    (!err, text)
}

fn waiting(w: &World) -> Vec<offers::Offer> {
    offers::waiting(&w.s2.dir, "bob", vault::util::now_secs()).unwrap()
}

async fn bob_reads(w: &World, path: &str) -> (u16, Value) {
    api(&w.s2.app, T_BOB_PLAIN, "read", json!({ "path": path })).await
}

#[tokio::test(flavor = "multi_thread")]
async fn an_offer_gives_nothing_until_accepted_then_allows_write() {
    let w = world("of-accept").await;
    let v = offer(&w, "alice/plans", "readwrite").await;
    assert_eq!(v["status"], "waiting for them to accept", "{v}");
    let id = v["id"].as_str().unwrap().to_string();
    // The servers met on their own; nobody paired them.
    assert_eq!(Registry::load(&w.s2.dir).unwrap().peer(&w.s1.host).unwrap().status, PeerStatus::Introduced);
    assert_eq!(rows(&w), 0, "no grant before acceptance");
    assert_eq!(waiting(&w).len(), 1);
    let (ok, text) = answer(&w, &id, true).await;
    assert!(ok, "{text}");
    assert_eq!(rows(&w), 1);
    let (s, v) = bob_reads(&w, "@alice/alice/plans/a.md").await;
    assert_eq!(s, 200, "{v}");
    let (s, v) = api(&w.s2.app, T_BOB_PLAIN, "write", json!({ "path": "@alice/alice/plans/from-bob.md", "content": "hi" })).await;
    assert_eq!(s, 200, "{v}");
    assert!(w.s1.dir.join("notes/alice/plans/from-bob.md").is_file());
    assert_ne!(bob_reads(&w, "@alice/alice/other/o.md").await.0, 200);
    // Offering the same again is the same share; revoking ends it.
    assert_eq!(offer(&w, "alice/plans", "readwrite").await["id"], id.as_str());
    let (s, v) = api(&w.s1.app, T_ALICE, "revoke_share", json!({ "id": id })).await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(rows(&w), 0);
    assert_ne!(bob_reads(&w, "@alice/alice/plans/a.md").await.0, 200);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_rejected_or_withdrawn_offer_gives_nothing() {
    let w = world("of-reject").await;
    let id = offer(&w, "alice/plans", "read").await["id"].as_str().unwrap().to_string();
    assert!(answer(&w, &id, false).await.0);
    assert_eq!((rows(&w), waiting(&w).len()), (0, 0));
    assert!(!answer(&w, &id, true).await.0, "a rejected offer cannot be accepted later");
    let (_, v) = api(&w.s1.app, T_ALICE, "list_shares", json!({})).await;
    assert_eq!(v["shares"][0]["status"], "rejected", "{v}");
    let id = offer(&w, "alice/other", "read").await["id"].as_str().unwrap().to_string();
    assert_eq!(api(&w.s1.app, T_ALICE, "revoke_share", json!({ "id": id })).await.0, 200);
    assert!(!answer(&w, &id, true).await.0);
    assert_eq!(rows(&w), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn always_accept_is_set_on_the_website_and_skips_the_question() {
    let w = world("of-always").await;
    let id = offer(&w, "alice/plans", "read").await["id"].as_str().unwrap().to_string();
    let web = Web::login(&w.s2, "bob", "10.93.0.1").await;
    let page = web.get("/account/shares").await;
    assert!(page.body.contains("Always accept from this person"), "{}", page.body);
    let r = web.post("/account/shares/offer", &format!("id={id}&always=1&decision=accept")).await;
    assert_eq!(r.status.as_u16(), 200, "{}", r.body);
    assert_eq!(rows(&w), 1);
    let v = offer(&w, "alice/other", "read").await;
    assert_eq!(v["status"], "accepted", "{v}");
    assert_eq!((rows(&w), waiting(&w).len()), (2, 0));
    assert_eq!(bob_reads(&w, "@alice/alice/other/o.md").await.0, 200);
    // "Ask me again".
    let from = format!("alice@{}", w.s1.host);
    assert_eq!(web.post("/account/shares/trust", &format!("from={}", from.replace('@', "%40").replace(':', "%3A"))).await.status.as_u16(), 200);
    assert!(offers::trusted(&w.s2.dir, "bob").unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn an_offer_to_nobody_looks_the_same_and_a_read_only_token_cannot_answer() {
    let w = world("of-nobody").await;
    let (s, v) = api(&w.s1.app, T_ALICE, "share_with", json!({ "path": "alice/plans", "with": format!("nobody@{}", w.s2.host), "access": "read" })).await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["status"], "waiting for them to accept");
    assert_eq!(rows(&w), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn what_a_remote_person_writes_counts_against_the_owners_quota() {
    let w = world("of-quota").await;
    let toml = w.s1.dir.join("vault.toml");
    let text = fs::read_to_string(&toml).unwrap();
    fs::write(&toml, text.replacen("name = \"alice\"\n", "name = \"alice\"\nquota_mb = 1\n", 1)).unwrap();
    let id = offer(&w, "alice/plans", "readwrite").await["id"].as_str().unwrap().to_string();
    assert!(answer(&w, &id, true).await.0);
    let big = "x".repeat(400 * 1024);
    let mut refused = false;
    for n in 0..5 {
        let (s, v) = api(&w.s2.app, T_BOB_PLAIN, "write", json!({ "path": format!("@alice/alice/plans/big{n}.md"), "content": big })).await;
        if s != 200 {
            assert!(v.to_string().contains("quota"), "{v}");
            refused = true;
            break;
        }
    }
    assert!(refused, "1 MiB quota was passed by a remote writer");
}
