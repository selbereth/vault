//! S13 (decision D5): a peer alias may not equal a local user name, ignoring ASCII case.
//! Same in-process setup as peer_pairing.rs; the local user is `Alice` (capital S).

use std::{
    fs,
    net::SocketAddr,
    path::PathBuf,
    sync::atomic::{AtomicU32, Ordering},
};

use axum::{body::Body, http::Request, Router};
use serde_json::{json, Value};
use vault::{
    config::hash_token,
    peer::{
        identity::Identity,
        registry::Registry,
    },
};
use tower::ServiceExt;

static N: AtomicU32 = AtomicU32::new(0);
const ADMIN: &str = "admin-token-for-pairing-tests";
const USER: &str = "plain-user-token-for-pairing-tests";

struct Srv {
    dir: PathBuf,
    app: Router,
    /// `127.0.0.1:<port>`: the server name peers use.
    host: String,
}

async fn srv(label: &str) -> Srv {
    let dir = std::env::temp_dir().join(format!("vault-alias-{}-{}-{label}", std::process::id(), N.fetch_add(1, Ordering::SeqCst)));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("notes")).unwrap();
    fs::write(
        dir.join("vault.toml"),
        format!(
            "[peer]\nallow_http_loopback = true\n\n[[users]]\nname = \"root\"\nrole = \"admin\"\ngrants = [{{ folder = \"\", access = \"readwrite\" }}]\n\n[[users]]\nname = \"MORGAN\"\n\n\
             [[tokens]]\nlabel = \"root\"\nuser = \"root\"\nsha256 = \"{}\"\ngrants = [{{ folder = \"\", access = \"readwrite\" }}]\n\n[[tokens]]\nlabel = \"morgan\"\nuser = \"MORGAN\"\nsha256 = \"{}\"\n",
            hash_token(ADMIN),
            hash_token(USER)
        ),
    )
    .unwrap();
    let app = vault::http::app(&dir).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let host = listener.local_addr().unwrap().to_string();
    let serve = app.clone();
    tokio::spawn(async move {
        axum::serve(listener, serve.into_make_service_with_connect_info::<SocketAddr>()).await.unwrap();
    });
    Srv { dir, app, host }
}

impl Srv {
    async fn call(&self, method: &str, path: &str, token: Option<&str>, body: Value) -> (u16, Value) {
        let mut rb = Request::builder().method(method).uri(path).header("host", &self.host).header("content-type", "application/json");
        if let Some(t) = token {
            rb = rb.header("authorization", format!("Bearer {t}"));
        }
        let resp = self.app.clone().oneshot(rb.body(Body::from(body.to_string())).unwrap()).await.unwrap();
        let status = resp.status().as_u16();
        let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20).await.unwrap();
        (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
    }

    async fn admin(&self, method: &str, path: &str, body: Value) -> (u16, Value) {
        self.call(method, path, Some(ADMIN), body).await
    }

    async fn invite(&self) -> (String, String) {
        let (s, v) = self.admin("POST", "/v1/admin/peers/invites", json!({})).await;
        assert_eq!(s, 200, "{v}");
        (v["invite"].as_str().unwrap().to_string(), v["fingerprint"].as_str().unwrap().to_string())
    }

    /// This server's own fingerprint in groups (created on first use).
    fn my_fingerprint(&self) -> String {
        Identity::load_or_create(&self.dir).unwrap().fingerprint_groups()
    }

    fn registry(&self) -> Registry {
        Registry::load(&self.dir).unwrap()
    }

}


fn alias_of(s: &Srv, peer: &str) -> String {
    s.registry().peer(peer).unwrap().alias.clone()
}

#[tokio::test(flavor = "multi_thread")]
async fn accept_refuses_an_alias_equal_to_a_local_user_in_any_case() {
    let a = srv("a").await;
    let b = srv("b").await;
    for alias in ["morgan", "MORGAN", "MORGAN"] {
        let (invite, fp_a) = a.invite().await;
        let (s, v) = b.admin("POST", "/v1/admin/peers/accept", json!({"invite": invite, "fingerprint": fp_a, "alias": alias})).await;
        // lowercase: refused as a user name (409); uppercase: refused by the format rule (400).
        assert_eq!(s, if alias == "morgan" { 409 } else { 400 }, "{alias}: {v}");
        if alias == "morgan" {
            assert!(v.to_string().contains("local user"), "{v}");
        }
        assert!(b.registry().peers.is_empty());
    }
    // Another alias is accepted.
    let (invite, fp_a) = a.invite().await;
    let (s, v) = b.admin("POST", "/v1/admin/peers/accept", json!({"invite": invite, "fingerprint": fp_a, "alias": "friend"})).await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(alias_of(&b, &a.host), "friend");
}

#[tokio::test(flavor = "multi_thread")]
async fn approve_and_alias_route_refuse_a_user_name_alias() {
    let a = srv("a").await;
    let b = srv("b").await;
    let (invite, fp_a) = a.invite().await;
    let (s, v) = b.admin("POST", "/v1/admin/peers/accept", json!({"invite": invite, "fingerprint": fp_a, "alias": "friend"})).await;
    assert_eq!(s, 200, "{v}");
    // alias route on b (pending peer a)
    for alias in ["morgan", "MORGAN"] {
        let (s, v) = b.admin("POST", &format!("/v1/admin/peers/{}/alias", a.host), json!({"alias": alias})).await;
        assert!(s == 409 || s == 400, "{alias}: {s} {v}");
        assert_eq!(alias_of(&b, &a.host), "friend");
    }
    let (s, v) = b.admin("POST", &format!("/v1/admin/peers/{}/alias", a.host), json!({"alias": "pal"})).await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(alias_of(&b, &a.host), "pal");
    // approve on a (pending peer b) with a colliding alias is refused and leaves the peer pending
    let (s, v) = a.admin("POST", &format!("/v1/admin/peers/{}/approve", b.host), json!({"fingerprint": b.my_fingerprint(), "alias": "morgan"})).await;
    assert_eq!(s, 409, "{v}");
    assert_eq!(a.registry().peer(&b.host).unwrap().status.as_str(), "pending");
    let (s, v) = a.admin("POST", &format!("/v1/admin/peers/{}/approve", b.host), json!({"fingerprint": b.my_fingerprint(), "alias": "bob"})).await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(alias_of(&a, &b.host), "bob");
}

#[tokio::test(flavor = "multi_thread")]
async fn alias_uniqueness_among_peers_is_unchanged() {
    let a = srv("a").await;
    let c = srv("c").await;
    let b = srv("b").await;
    let (invite, fp) = a.invite().await;
    let (s, v) = b.admin("POST", "/v1/admin/peers/accept", json!({"invite": invite, "fingerprint": fp, "alias": "friend"})).await;
    assert_eq!(s, 200, "{v}");
    let (invite, fp) = c.invite().await;
    let (s, v) = b.admin("POST", "/v1/admin/peers/accept", json!({"invite": invite, "fingerprint": fp, "alias": "friend"})).await;
    assert_eq!(s, 409, "{v}");
    assert!(v.to_string().contains("another peer"), "{v}");
    assert_eq!(b.registry().peers.len(), 1);
}
