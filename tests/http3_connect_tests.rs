// Copyright (c) 2026 Cloudflare, Inc.
// Licensed under the Apache 2.0 license found in the LICENSE file or at:
//     https://opensource.org/licenses/Apache-2.0

use boring::asn1::Asn1Time;
use boring::ec::{EcGroup, EcKey};
use boring::hash::MessageDigest;
use boring::nid::Nid;
use boring::pkey::{PKey, Private};
use boring::ssl::{AlpnError, SslAcceptor, SslCredential, SslMethod};
use boring::x509::extension::SubjectAlternativeName;
use boring::x509::{X509, X509NameBuilder};
use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use http::{Request, Response, StatusCode, Version};
use http_body_util::{BodyExt, Full};
use httpmock::MockServer;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use pvcli::args::ResolveOverride;
use pvcli::{Args, raw_run};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio_quiche::buf_factory::BufFactory;
use tokio_quiche::http3::driver::{
    InboundFrame, InboundFrameStream, OutboundFrame, OutboundFrameSender, ServerH3Driver,
    ServerH3Event,
};
use tokio_quiche::http3::settings::Http3Settings;
use tokio_quiche::metrics::DefaultMetrics;
use tokio_quiche::quiche::h3::{self, NameValue as _};
use tokio_quiche::settings::{
    CertificateKind, ConnectionParams, Hooks, QuicSettings, TlsCertificatePaths,
};

struct TempCert {
    cert: X509,
    key: PKey<Private>,
    cert_path: PathBuf,
    key_path: PathBuf,
}

impl TempCert {
    fn generate(san_dns: &[&str]) -> Self {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();

        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
        let ec_key = EcKey::generate(&group).unwrap();
        let key = PKey::from_ec_key(ec_key).unwrap();

        let mut name_builder = X509NameBuilder::new().unwrap();
        name_builder
            .append_entry_by_text("CN", san_dns.first().copied().unwrap_or("localhost"))
            .unwrap();
        let name = name_builder.build();

        let mut builder = X509::builder().unwrap();
        builder.set_version(2).unwrap();
        builder.set_subject_name(&name).unwrap();
        builder.set_issuer_name(&name).unwrap();
        builder.set_pubkey(&key).unwrap();
        let not_before = Asn1Time::days_from_now(0).unwrap();
        let not_after = Asn1Time::days_from_now(1).unwrap();
        builder.set_not_before(&not_before).unwrap();
        builder.set_not_after(&not_after).unwrap();

        let mut san = SubjectAlternativeName::new();
        for dns in san_dns {
            san.dns(dns);
        }
        san.ip("127.0.0.1");
        let ext = san.build(&builder.x509v3_context(None, None)).unwrap();
        builder.append_extension(&ext).unwrap();

        builder.sign(&key, MessageDigest::sha256()).unwrap();
        let cert = builder.build();

        let dir = std::env::temp_dir();
        let cert_path = dir.join(format!("pvcli-h3-test-{pid}-{id}-cert.pem"));
        let key_path = dir.join(format!("pvcli-h3-test-{pid}-{id}-key.pem"));
        std::fs::write(&cert_path, cert.to_pem().unwrap()).unwrap();
        std::fs::write(&key_path, key.private_key_to_pem_pkcs8().unwrap()).unwrap();

        Self {
            cert,
            key,
            cert_path,
            key_path,
        }
    }

    fn cert_path_str(&self) -> String {
        self.cert_path.to_string_lossy().into_owned()
    }

    fn key_path_str(&self) -> String {
        self.key_path.to_string_lossy().into_owned()
    }
}

impl Drop for TempCert {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.cert_path);
        let _ = std::fs::remove_file(&self.key_path);
    }
}

#[derive(Clone, Copy)]
enum TargetAlpn {
    H2,
    Http11,
}

struct MockTlsTarget {
    addr: SocketAddr,
    cert: TempCert,
    _task: tokio::task::JoinHandle<()>,
}

impl MockTlsTarget {
    async fn start(alpn: TargetAlpn) -> Self {
        let cert = TempCert::generate(&["target.internal", "localhost"]);
        let mut acceptor_builder = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
        acceptor_builder.set_certificate(&cert.cert).unwrap();
        acceptor_builder.set_private_key(&cert.key).unwrap();
        acceptor_builder.set_alpn_select_callback(move |_ssl, client_protos| {
            let wanted: &[u8] = match alpn {
                TargetAlpn::H2 => b"h2",
                TargetAlpn::Http11 => b"http/1.1",
            };
            let mut idx = 0;
            while idx < client_protos.len() {
                let len = client_protos[idx] as usize;
                idx += 1;
                if idx + len <= client_protos.len() && &client_protos[idx..idx + len] == wanted {
                    return Ok(wanted);
                }
                idx += len;
            }
            Err(AlpnError::NOACK)
        });
        let acceptor = Arc::new(acceptor_builder.build());

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let task = tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let acceptor = Arc::clone(&acceptor);
                tokio::spawn(async move {
                    let Ok(tls) = tokio_boring::accept(&acceptor, tcp).await else {
                        return;
                    };
                    let io = TokioIo::new(tls);
                    let service = service_fn(Self::handle);
                    match alpn {
                        TargetAlpn::H2 => {
                            let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                                .serve_connection(io, service)
                                .await;
                        }
                        TargetAlpn::Http11 => {
                            let _ = hyper::server::conn::http1::Builder::new()
                                .serve_connection(io, service)
                                .await;
                        }
                    }
                });
            }
        });

        Self {
            addr,
            cert,
            _task: task,
        }
    }

    async fn handle(req: Request<Incoming>) -> Result<Response<Full<Bytes>>, hyper::Error> {
        let method = req.method().clone();
        let path = req.uri().path().to_string();
        let body = req.into_body().collect().await?.to_bytes();

        let resp = match (method.as_str(), path.as_str()) {
            ("GET", "/hello") => Response::builder()
                .status(StatusCode::OK)
                .body(Full::new(Bytes::from_static(b"hello over h3 connect-tls")))
                .unwrap(),
            ("POST", "/echo") => Response::builder()
                .status(StatusCode::OK)
                .body(Full::new(body))
                .unwrap(),
            _ => Response::builder()
                .status(StatusCode::NOT_FOUND)
                .body(Full::new(Bytes::from_static(b"not found")))
                .unwrap(),
        };
        Ok(resp)
    }
}

struct MockH3ConnectProxy {
    addr: SocketAddr,
    cert: TempCert,
    _task: tokio::task::JoinHandle<()>,
}

impl MockH3ConnectProxy {
    async fn start(
        authority_overrides: HashMap<String, SocketAddr>,
        required_auth: Option<String>,
    ) -> Self {
        let cert = TempCert::generate(&["proxy.internal", "localhost"]);
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();

        let cert_path = cert.cert_path_str();
        let key_path = cert.key_path_str();
        let tls_paths = TlsCertificatePaths {
            cert: &cert_path,
            private_key: &key_path,
            kind: CertificateKind::X509,
        };
        let params =
            ConnectionParams::new_server(QuicSettings::default(), tls_paths, Hooks::default());

        let mut listeners = tokio_quiche::listen([socket], params, DefaultMetrics).unwrap();
        let mut accept_stream = listeners.pop().unwrap();
        let overrides = Arc::new(authority_overrides);
        let required_auth = Arc::new(required_auth);

        let task = tokio::spawn(async move {
            while let Some(conn_res) = accept_stream.next().await {
                let Ok(conn) = conn_res else {
                    continue;
                };
                let (driver, mut controller) = ServerH3Driver::new(Http3Settings::default());
                conn.start(driver);

                let overrides = Arc::clone(&overrides);
                let required_auth = Arc::clone(&required_auth);
                tokio::spawn(async move {
                    while let Some(event) = controller.event_receiver_mut().recv().await {
                        let ServerH3Event::Headers {
                            incoming_headers, ..
                        } = event
                        else {
                            continue;
                        };

                        let overrides = Arc::clone(&overrides);
                        let required_auth = Arc::clone(&required_auth);
                        tokio::spawn(async move {
                            Self::handle_connect(
                                incoming_headers.headers,
                                incoming_headers.send,
                                incoming_headers.recv,
                                overrides,
                                required_auth,
                            )
                            .await;
                        });
                    }
                });
            }
        });

        Self {
            addr,
            cert,
            _task: task,
        }
    }

    async fn handle_connect(
        headers: Vec<h3::Header>,
        mut send: OutboundFrameSender,
        mut recv: InboundFrameStream,
        overrides: Arc<HashMap<String, SocketAddr>>,
        required_auth: Arc<Option<String>>,
    ) {
        let mut method = None;
        let mut authority = None;
        let mut has_scheme = false;
        let mut has_path = false;
        let mut proxy_auth = None;

        for h in &headers {
            match h.name() {
                b":method" => method = Some(String::from_utf8_lossy(h.value()).into_owned()),
                b":authority" => authority = Some(String::from_utf8_lossy(h.value()).into_owned()),
                b":scheme" => has_scheme = true,
                b":path" => has_path = true,
                b"proxy-authorization" => {
                    proxy_auth = Some(String::from_utf8_lossy(h.value()).into_owned());
                }
                _ => {}
            }
        }

        if method.as_deref() != Some("CONNECT") || has_scheme || has_path {
            let _ = send
                .send(OutboundFrame::Headers(
                    vec![h3::Header::new(b":status", b"400")],
                    None,
                ))
                .await;
            let _ = send.send(OutboundFrame::Body(Bytes::new(), true)).await;
            return;
        }

        if let Some(expected) = required_auth.as_deref() {
            if proxy_auth.as_deref() != Some(expected) {
                let _ = send
                    .send(OutboundFrame::Headers(
                        vec![h3::Header::new(b":status", b"407")],
                        None,
                    ))
                    .await;
                let _ = send.send(OutboundFrame::Body(Bytes::new(), true)).await;
                return;
            }
        }

        let Some(authority) = authority else {
            let _ = send
                .send(OutboundFrame::Headers(
                    vec![h3::Header::new(b":status", b"400")],
                    None,
                ))
                .await;
            let _ = send.send(OutboundFrame::Body(Bytes::new(), true)).await;
            return;
        };

        let target_stream = match overrides.get(&authority) {
            Some(addr) => TcpStream::connect(addr).await,
            None => TcpStream::connect(&authority).await,
        };

        let Ok(tcp) = target_stream else {
            let _ = send
                .send(OutboundFrame::Headers(
                    vec![h3::Header::new(b":status", b"502")],
                    None,
                ))
                .await;
            let _ = send.send(OutboundFrame::Body(Bytes::new(), true)).await;
            return;
        };

        if send
            .send(OutboundFrame::Headers(
                vec![h3::Header::new(b":status", b"200")],
                None,
            ))
            .await
            .is_err()
        {
            return;
        }

        let (mut tcp_read, mut tcp_write) = tcp.into_split();

        let c2t = async move {
            while let Some(frame) = recv.recv().await {
                if let InboundFrame::Body(data, fin) = frame {
                    if !data.is_empty() && tcp_write.write_all(&data).await.is_err() {
                        break;
                    }
                    if fin {
                        let _ = tcp_write.shutdown().await;
                        break;
                    }
                }
            }
        };

        let t2c = async move {
            let mut buf = vec![0u8; BufFactory::MAX_BUF_SIZE];
            loop {
                match tcp_read.read(&mut buf).await {
                    Ok(0) => {
                        let _ = send.send(OutboundFrame::Body(Bytes::new(), true)).await;
                        break;
                    }
                    Ok(n) => {
                        let chunk = Bytes::copy_from_slice(&buf[..n]);
                        if send.send(OutboundFrame::Body(chunk, false)).await.is_err() {
                            break;
                        }
                    }
                    Err(_) => {
                        let _ = send.send(OutboundFrame::Body(Bytes::new(), true)).await;
                        break;
                    }
                }
            }
        };

        let _ = tokio::join!(c2t, t2c);
    }
}

#[tokio::test]
async fn test_h3_connect_tls_h2_get_and_post() {
    let target = MockTlsTarget::start(TargetAlpn::H2).await;
    let mut overrides = HashMap::new();
    overrides.insert(
        format!("target.internal:{}", target.addr.port()),
        target.addr,
    );

    let auth = "Bearer test-secret-token";
    let proxy = MockH3ConnectProxy::start(overrides, Some(auth.to_string())).await;

    let get_args = Args {
        url: format!("https://target.internal:{}/hello", target.addr.port()),
        proxy: Some(format!("https://proxy.internal:{}", proxy.addr.port())),
        proxy_http3: true,
        proxy_cacert: Some(proxy.cert.cert_path_str()),
        proxy_header: vec![format!("Proxy-Authorization: {auth}")],
        cacert: Some(target.cert.cert_path_str()),
        resolve: vec![ResolveOverride {
            host: "proxy.internal".into(),
            port: proxy.addr.port(),
            addresses: vec![proxy.addr],
        }],
        ..Default::default()
    };

    let resp = raw_run(get_args).await.expect("H3 CONNECT-TLS GET failed");
    assert_eq!(resp.status, 200);
    assert_eq!(resp.version, Version::HTTP_2);
    assert_eq!(resp.body_as_string_lossy(), "hello over h3 connect-tls");

    let post_args = Args {
        url: format!("https://target.internal:{}/echo", target.addr.port()),
        data: Some("h3-connect-tls-post-payload".into()),
        proxy: Some(format!("https://proxy.internal:{}", proxy.addr.port())),
        proxy_http3: true,
        proxy_cacert: Some(proxy.cert.cert_path_str()),
        proxy_header: vec![format!("Proxy-Authorization: {auth}")],
        cacert: Some(target.cert.cert_path_str()),
        resolve: vec![ResolveOverride {
            host: "proxy.internal".into(),
            port: proxy.addr.port(),
            addresses: vec![proxy.addr],
        }],
        ..Default::default()
    };

    let resp = raw_run(post_args)
        .await
        .expect("H3 CONNECT-TLS POST failed");
    assert_eq!(resp.status, 200);
    assert_eq!(resp.version, Version::HTTP_2);
    assert_eq!(resp.body_as_string_lossy(), "h3-connect-tls-post-payload");
}

#[tokio::test]
async fn test_h3_connect_tls_h1_get_and_post() {
    let target = MockTlsTarget::start(TargetAlpn::Http11).await;
    let mut overrides = HashMap::new();
    overrides.insert(
        format!("target.internal:{}", target.addr.port()),
        target.addr,
    );

    let proxy = MockH3ConnectProxy::start(overrides, None).await;

    let get_args = Args {
        url: format!("https://target.internal:{}/hello", target.addr.port()),
        proxy: Some(format!("https://proxy.internal:{}", proxy.addr.port())),
        proxy_http3: true,
        proxy_cacert: Some(proxy.cert.cert_path_str()),
        cacert: Some(target.cert.cert_path_str()),
        resolve: vec![ResolveOverride {
            host: "proxy.internal".into(),
            port: proxy.addr.port(),
            addresses: vec![proxy.addr],
        }],
        ..Default::default()
    };

    let resp = raw_run(get_args)
        .await
        .expect("H3 CONNECT-TLS H1 GET failed");
    assert_eq!(resp.status, 200);
    assert_eq!(resp.version, Version::HTTP_11);
    assert_eq!(resp.body_as_string_lossy(), "hello over h3 connect-tls");

    let post_args = Args {
        url: format!("https://target.internal:{}/echo", target.addr.port()),
        data: Some("h1-over-h3-connect".into()),
        proxy: Some(format!("https://proxy.internal:{}", proxy.addr.port())),
        proxy_http3: true,
        proxy_cacert: Some(proxy.cert.cert_path_str()),
        cacert: Some(target.cert.cert_path_str()),
        resolve: vec![ResolveOverride {
            host: "proxy.internal".into(),
            port: proxy.addr.port(),
            addresses: vec![proxy.addr],
        }],
        ..Default::default()
    };

    let resp = raw_run(post_args)
        .await
        .expect("H3 CONNECT-TLS H1 POST failed");
    assert_eq!(resp.status, 200);
    assert_eq!(resp.version, Version::HTTP_11);
    assert_eq!(resp.body_as_string_lossy(), "h1-over-h3-connect");
}

#[tokio::test]
async fn test_h3_connect_tls_large_payload() {
    let target = MockTlsTarget::start(TargetAlpn::H2).await;
    let mut overrides = HashMap::new();
    overrides.insert(
        format!("target.internal:{}", target.addr.port()),
        target.addr,
    );

    let proxy = MockH3ConnectProxy::start(overrides, None).await;
    // Exceeds BufFactory::MAX_BUF_SIZE (64 KiB) to exercise multi-chunk H3Body streaming
    let payload: String = "0123456789abcdef".repeat(10_000);

    let args = Args {
        url: format!("https://target.internal:{}/echo", target.addr.port()),
        data: Some(payload.clone()),
        proxy: Some(format!("https://proxy.internal:{}", proxy.addr.port())),
        proxy_http3: true,
        proxy_cacert: Some(proxy.cert.cert_path_str()),
        cacert: Some(target.cert.cert_path_str()),
        resolve: vec![ResolveOverride {
            host: "proxy.internal".into(),
            port: proxy.addr.port(),
            addresses: vec![proxy.addr],
        }],
        ..Default::default()
    };

    let resp = raw_run(args)
        .await
        .expect("H3 CONNECT-TLS large POST failed");
    assert_eq!(resp.status, 200);
    assert_eq!(resp.version, Version::HTTP_2);
    assert_eq!(resp.body_as_string_lossy(), payload);
}

#[tokio::test]
async fn test_h3_connect_plain_http_target() {
    let target = MockServer::start();
    target.mock(|when, then| {
        when.method("GET").path("/plain");
        then.status(200).body("plain http through h3 connect");
    });

    let proxy = MockH3ConnectProxy::start(HashMap::new(), None).await;

    let args = Args {
        url: format!("{}/plain", target.base_url()),
        proxy: Some(format!("https://proxy.internal:{}", proxy.addr.port())),
        proxy_http3: true,
        proxy_cacert: Some(proxy.cert.cert_path_str()),
        resolve: vec![ResolveOverride {
            host: "proxy.internal".into(),
            port: proxy.addr.port(),
            addresses: vec![proxy.addr],
        }],
        ..Default::default()
    };

    let resp = raw_run(args)
        .await
        .expect("H3 CONNECT plain HTTP GET failed");
    assert_eq!(resp.status, 200);
    assert_eq!(resp.version, Version::HTTP_11);
    assert_eq!(resp.body_as_string_lossy(), "plain http through h3 connect");
}

#[tokio::test]
async fn test_h3_connect_proxy_auth_rejected() {
    let target = MockTlsTarget::start(TargetAlpn::H2).await;
    let proxy = MockH3ConnectProxy::start(HashMap::new(), Some("Bearer expected".into())).await;

    let args = Args {
        url: format!("https://target.internal:{}/hello", target.addr.port()),
        proxy: Some(format!("https://proxy.internal:{}", proxy.addr.port())),
        proxy_http3: true,
        proxy_cacert: Some(proxy.cert.cert_path_str()),
        cacert: Some(target.cert.cert_path_str()),
        resolve: vec![ResolveOverride {
            host: "proxy.internal".into(),
            port: proxy.addr.port(),
            addresses: vec![proxy.addr],
        }],
        ..Default::default()
    };

    let err = raw_run(args).await.expect_err("Expected 407 failure");
    let err_str = format!("{err:?}");
    assert!(
        err_str.contains("407"),
        "expected error to mention 407, got: {err_str}"
    );
}

#[tokio::test]
async fn test_h3_connect_tls_untrusted_target_cert_fails() {
    let target = MockTlsTarget::start(TargetAlpn::H2).await;
    let mut overrides = HashMap::new();
    overrides.insert(
        format!("target.internal:{}", target.addr.port()),
        target.addr,
    );

    let proxy = MockH3ConnectProxy::start(overrides, None).await;

    // Pass proxy's cert as target's CA (wrong CA for target) -> inner TLS handshake must fail
    let args = Args {
        url: format!("https://target.internal:{}/hello", target.addr.port()),
        proxy: Some(format!("https://proxy.internal:{}", proxy.addr.port())),
        proxy_http3: true,
        proxy_cacert: Some(proxy.cert.cert_path_str()),
        cacert: Some(proxy.cert.cert_path_str()),
        resolve: vec![ResolveOverride {
            host: "proxy.internal".into(),
            port: proxy.addr.port(),
            addresses: vec![proxy.addr],
        }],
        ..Default::default()
    };

    let err = raw_run(args)
        .await
        .expect_err("Expected inner TLS verification failure");
    let err_str = format!("{err:?}");
    assert!(
        err_str.contains("TLS handshake failed"),
        "expected TLS handshake error, got: {err_str}"
    );
}

#[tokio::test]
async fn test_h3_connect_with_inner_http3_still_unsupported() {
    let args = Args {
        url: "https://target.internal/hello".into(),
        proxy: Some("https://proxy.internal".into()),
        proxy_http3: true,
        http3: true,
        ..Default::default()
    };

    let err = raw_run(args)
        .await
        .expect_err("Expected MASQUE unsupported error");
    let err_str = format!("{err:?}");
    assert!(
        err_str.contains("MASQUE"),
        "expected MASQUE unsupported error, got: {err_str}"
    );
}

#[tokio::test]
async fn test_h3_connect_tls_rpk_proxy_and_target() {
    let generate_rpk = |tag: &str| {
        let pid = std::process::id();
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
        let ec_key = EcKey::generate(&group).unwrap();
        let key = PKey::from_ec_key(ec_key).unwrap();
        let spki_der = key.public_key_to_der().unwrap();
        let dir = std::env::temp_dir();
        let pub_path = dir.join(format!("pvcli-h3-connect-rpk-{pid}-{tag}-pub.der"));
        let key_path = dir.join(format!("pvcli-h3-connect-rpk-{pid}-{tag}-key.pem"));
        std::fs::write(&pub_path, &spki_der).unwrap();
        std::fs::write(&key_path, key.private_key_to_pem_pkcs8().unwrap()).unwrap();
        (key, spki_der, pub_path, key_path)
    };

    let (target_key, target_spki, target_pub_path, target_key_path) = generate_rpk("target");
    let (proxy_key, proxy_spki, proxy_pub_path, proxy_key_path) = generate_rpk("proxy");
    let _ = (proxy_key, proxy_spki);

    // Start RPK H2 target
    let mut target_cred = SslCredential::new_raw_public_key().unwrap();
    target_cred.set_spki_bytes(Some(&target_spki)).unwrap();
    target_cred.set_private_key(&target_key).unwrap();
    let mut target_acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
    target_acceptor
        .add_credential(&target_cred.build())
        .unwrap();
    target_acceptor.set_alpn_select_callback(|_ssl, client_protos| {
        let mut idx = 0;
        while idx < client_protos.len() {
            let len = client_protos[idx] as usize;
            idx += 1;
            if idx + len <= client_protos.len() && &client_protos[idx..idx + len] == b"h2" {
                return Ok(b"h2");
            }
            idx += len;
        }
        Err(AlpnError::NOACK)
    });
    let target_acceptor = Arc::new(target_acceptor.build());
    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    let target_task = tokio::spawn(async move {
        while let Ok((tcp, _)) = target_listener.accept().await {
            let acceptor = Arc::clone(&target_acceptor);
            tokio::spawn(async move {
                let Ok(tls) = tokio_boring::accept(&acceptor, tcp).await else {
                    return;
                };
                let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(tls), service_fn(MockTlsTarget::handle))
                    .await;
            });
        }
    });

    // Start RPK H3 CONNECT proxy
    let proxy_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_socket.local_addr().unwrap();
    let proxy_pub_str = proxy_pub_path.to_string_lossy().into_owned();
    let proxy_key_str = proxy_key_path.to_string_lossy().into_owned();
    let tls_paths = TlsCertificatePaths {
        cert: &proxy_pub_str,
        private_key: &proxy_key_str,
        kind: CertificateKind::RawPublicKey,
    };
    let params = ConnectionParams::new_server(QuicSettings::default(), tls_paths, Hooks::default());
    let mut listeners = tokio_quiche::listen([proxy_socket], params, DefaultMetrics).unwrap();
    let mut accept_stream = listeners.pop().unwrap();
    let mut overrides = HashMap::new();
    overrides.insert(
        format!("target.internal:{}", target_addr.port()),
        target_addr,
    );
    let overrides = Arc::new(overrides);
    let proxy_task = tokio::spawn(async move {
        while let Some(conn_res) = accept_stream.next().await {
            let Ok(conn) = conn_res else {
                continue;
            };
            let (driver, mut controller) = ServerH3Driver::new(Http3Settings::default());
            conn.start(driver);
            let overrides = Arc::clone(&overrides);
            tokio::spawn(async move {
                while let Some(event) = controller.event_receiver_mut().recv().await {
                    let ServerH3Event::Headers {
                        incoming_headers, ..
                    } = event
                    else {
                        continue;
                    };
                    let overrides = Arc::clone(&overrides);
                    tokio::spawn(async move {
                        MockH3ConnectProxy::handle_connect(
                            incoming_headers.headers,
                            incoming_headers.send,
                            incoming_headers.recv,
                            overrides,
                            Arc::new(None),
                        )
                        .await;
                    });
                }
            });
        }
    });

    let args = Args {
        url: format!("https://target.internal:{}/hello", target_addr.port()),
        proxy: Some(format!("https://proxy.internal:{}", proxy_addr.port())),
        proxy_http3: true,
        proxy_rpk: Some(proxy_pub_str),
        rpk: Some(target_pub_path.to_string_lossy().into_owned()),
        resolve: vec![ResolveOverride {
            host: "proxy.internal".into(),
            port: proxy_addr.port(),
            addresses: vec![proxy_addr],
        }],
        ..Default::default()
    };

    let resp = raw_run(args)
        .await
        .expect("H3 CONNECT with RPK proxy and RPK target failed");
    assert_eq!(resp.status, 200);
    assert_eq!(resp.version, Version::HTTP_2);
    assert_eq!(resp.body_as_string_lossy(), "hello over h3 connect-tls");

    target_task.abort();
    proxy_task.abort();
    let _ = std::fs::remove_file(&target_pub_path);
    let _ = std::fs::remove_file(&target_key_path);
    let _ = std::fs::remove_file(&proxy_pub_path);
    let _ = std::fs::remove_file(&proxy_key_path);
}
