use super::*;
use russh::keys::{Algorithm, EcdsaCurve, ssh_key::private::RsaKeypair};
use russh::server;

struct TestServer(Algorithm);

impl server::Handler for TestServer {
    type Error = russh::Error;

    async fn auth_publickey(
        &mut self,
        _: &str,
        key: server::VerifiedPublicKey<'_>,
    ) -> Result<server::Auth, Self::Error> {
        assert_eq!(key.algorithm, &self.0);
        Ok(server::Auth::Accept)
    }
}

async fn check_signature(key: Arc<PrivateKey>, advertised: Vec<Algorithm>, expected: Algorithm) {
    let host = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
    let mut config = server::Config::default();
    config.keys.push(host);
    config.preferred.key = advertised.into();
    let (client_io, server_io) = tokio::io::duplex(65536);
    let server = tokio::spawn(async move {
        server::run_stream(Arc::new(config), server_io, TestServer(expected))
            .await
            .unwrap()
            .await
    });
    let handler = ClientHandler::new(HostKeyPolicy::AcceptAny, "test".into(), 22);
    let mut handle =
        client::connect_stream(Arc::new(client::Config::default()), client_io, handler)
            .await
            .unwrap();
    let key = signing_key(&handle, key).await.unwrap();
    let result = handle.authenticate_publickey("test", key).await.unwrap();
    assert!(result.success());
    server.abort();
}

#[tokio::test]
async fn ed25519_and_ecdsa_signatures() {
    use EcdsaCurve::*;
    for algorithm in [
        Algorithm::Ed25519,
        Algorithm::Ecdsa { curve: NistP256 },
        Algorithm::Ecdsa { curve: NistP384 },
        Algorithm::Ecdsa { curve: NistP521 },
    ] {
        let key = PrivateKey::random(&mut rand::rng(), algorithm.clone()).unwrap();
        check_signature(Arc::new(key), vec![Algorithm::Ed25519], algorithm).await;
    }
}

#[tokio::test]
async fn rsa_negotiates_server_signature_algorithms() {
    let pair = RsaKeypair::random(&mut rand::rng(), 2048).unwrap();
    let key = Arc::new(PrivateKey::new(pair.into(), "").unwrap());
    let legacy = Algorithm::Rsa { hash: None };
    let sha256 = Algorithm::Rsa {
        hash: Some(HashAlg::Sha256),
    };
    let sha512 = Algorithm::Rsa {
        hash: Some(HashAlg::Sha512),
    };
    check_signature(
        key.clone(),
        vec![Algorithm::Ed25519, sha256.clone(), sha512.clone()],
        sha512,
    )
    .await;
    check_signature(
        key.clone(),
        vec![Algorithm::Ed25519, legacy.clone(), sha256.clone()],
        sha256.clone(),
    )
    .await;
    check_signature(
        key.clone(),
        vec![Algorithm::Ed25519, legacy.clone()],
        legacy,
    )
    .await;
    check_signature(key, vec![Algorithm::Ed25519], sha256).await;
}
