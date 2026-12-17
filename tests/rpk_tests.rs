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
use futures_util::{SinkExt, StreamExt, TryStreamExt};
use http::{Request, Response, StatusCode, Version};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_binary::{decode_request, encode_response};
use hyper_util::rt::{TokioExecutor, TokioIo};
use ohttp_hpke::keys::derive_key_pair;
use ohttp_hpke::server::{ServerConfig, decode_request_header, encode_config};
use ohttp_hpke::{AeadId, KdfId, KemId};
use pvcli::args::ResolveOverride;
use pvcli::{Args, raw_run};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use stream_buf::{EmptyStreamBuf, StreamBuf};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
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

const MESSAGE_BHTTP_REQUEST: &str = "message/bhttp request";
const MESSAGE_BHTTP_RESPONSE: &str = "message/bhttp response";

fn unique_temp_path(suffix: &str) -> PathBuf {
    static COUNTER: AtomicUsize = AtomicUsize::new(0);
    let id = COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    std::env::temp_dir().join(format!("pvcli-rpk-test-{pid}-{id}-{suffix}"))
}

struct TempRpk {
    key: PKey<Private>,
    spki_der: Vec<u8>,
    pub_pem_path: PathBuf,
    pub_der_path: PathBuf,
    key_pem_path: PathBuf,
}

impl TempRpk {
    fn generate() -> Self {
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
        let ec_key = EcKey::generate(&group).unwrap();
        let key = PKey::from_ec_key(ec_key).unwrap();
        let spki_der = key.public_key_to_der().unwrap();
        let spki_pem = key.public_key_to_pem().unwrap();
        let key_pem = key.private_key_to_pem_pkcs8().unwrap();

        let pub_pem_path = unique_temp_path("pub.pem");
        let pub_der_path = unique_temp_path("pub.der");
        let key_pem_path = unique_temp_path("key.pem");
        std::fs::write(&pub_pem_path, &spki_pem).unwrap();
        std::fs::write(&pub_der_path, &spki_der).unwrap();
        std::fs::write(&key_pem_path, &key_pem).unwrap();

        Self {
            key,
            spki_der,
            pub_pem_path,
            pub_der_path,
            key_pem_path,
        }
    }

    fn pub_pem_str(&self) -> String {
        self.pub_pem_path.to_string_lossy().into_owned()
    }

    fn pub_der_str(&self) -> String {
        self.pub_der_path.to_string_lossy().into_owned()
    }

    fn key_pem_str(&self) -> String {
        self.key_pem_path.to_string_lossy().into_owned()
    }

    fn credential(&self) -> SslCredential {
        let mut cred = SslCredential::new_raw_public_key().unwrap();
        cred.set_spki_bytes(Some(&self.spki_der)).unwrap();
        cred.set_private_key(&self.key).unwrap();
        cred.build()
    }
}

impl Drop for TempRpk {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.pub_pem_path);
        let _ = std::fs::remove_file(&self.pub_der_path);
        let _ = std::fs::remove_file(&self.key_pem_path);
    }
}

struct TempX509Cert {
    cert: X509,
    key: PKey<Private>,
    cert_path: PathBuf,
}

impl TempX509Cert {
    fn generate(san_dns: &[&str]) -> Self {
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

        let cert_path = unique_temp_path("x509-cert.pem");
        std::fs::write(&cert_path, cert.to_pem().unwrap()).unwrap();

        Self {
            cert,
            key,
            cert_path,
        }
    }
}

impl Drop for TempX509Cert {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.cert_path);
    }
}

fn build_rpk_acceptor(rpk: &TempRpk, alpn: &'static [u8]) -> Arc<SslAcceptor> {
    let mut builder = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
    builder.add_credential(&rpk.credential()).unwrap();
    builder.set_alpn_select_callback(move |_ssl, client_protos| {
        let mut idx = 0;
        while idx < client_protos.len() {
            let len = client_protos[idx] as usize;
            idx += 1;
            if idx + len <= client_protos.len() && &client_protos[idx..idx + len] == alpn {
                return Ok(alpn);
            }
            idx += len;
        }
        Err(AlpnError::NOACK)
    });
    Arc::new(builder.build())
}

fn build_x509_acceptor(cert: &TempX509Cert, alpn: &'static [u8]) -> Arc<SslAcceptor> {
    let mut builder = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
    builder.set_certificate(&cert.cert).unwrap();
    builder.set_private_key(&cert.key).unwrap();
    builder.set_alpn_select_callback(move |_ssl, client_protos| {
        let mut idx = 0;
        while idx < client_protos.len() {
            let len = client_protos[idx] as usize;
            idx += 1;
            if idx + len <= client_protos.len() && &client_protos[idx..idx + len] == alpn {
                return Ok(alpn);
            }
            idx += len;
        }
        Err(AlpnError::NOACK)
    });
    Arc::new(builder.build())
}

struct MockH2RpkServer {
    addr: SocketAddr,
    rpk: TempRpk,
    _task: tokio::task::JoinHandle<()>,
}

impl MockH2RpkServer {
    async fn start(alpn: &'static [u8]) -> Self {
        let rpk = TempRpk::generate();
        let acceptor = build_rpk_acceptor(&rpk, alpn);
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
                    if alpn == b"h2" {
                        let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                            .serve_connection(io, service)
                            .await;
                    } else {
                        let _ = hyper::server::conn::http1::Builder::new()
                            .serve_connection(io, service)
                            .await;
                    }
                });
            }
        });

        Self {
            addr,
            rpk,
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
                .body(Full::new(Bytes::from_static(b"hello over rpk")))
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

struct MockH3RpkServer {
    addr: SocketAddr,
    rpk: TempRpk,
    _task: tokio::task::JoinHandle<()>,
}

impl MockH3RpkServer {
    async fn start() -> Self {
        let rpk = TempRpk::generate();
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();

        let spki_path = rpk.pub_der_str();
        let key_path = rpk.key_pem_str();
        let tls_paths = TlsCertificatePaths {
            cert: &spki_path,
            private_key: &key_path,
            kind: CertificateKind::RawPublicKey,
        };
        let params =
            ConnectionParams::new_server(QuicSettings::default(), tls_paths, Hooks::default());

        let mut listeners = tokio_quiche::listen([socket], params, DefaultMetrics).unwrap();
        let mut accept_stream = listeners.pop().unwrap();

        let task = tokio::spawn(async move {
            while let Some(conn_res) = accept_stream.next().await {
                let Ok(conn) = conn_res else {
                    continue;
                };
                let (driver, mut controller) = ServerH3Driver::new(Http3Settings::default());
                conn.start(driver);

                tokio::spawn(async move {
                    while let Some(event) = controller.event_receiver_mut().recv().await {
                        let ServerH3Event::Headers {
                            incoming_headers, ..
                        } = event
                        else {
                            continue;
                        };

                        tokio::spawn(async move {
                            Self::handle(
                                incoming_headers.headers,
                                incoming_headers.send,
                                incoming_headers.recv,
                            )
                            .await;
                        });
                    }
                });
            }
        });

        Self {
            addr,
            rpk,
            _task: task,
        }
    }

    async fn handle(
        headers: Vec<h3::Header>,
        mut send: OutboundFrameSender,
        mut recv: InboundFrameStream,
    ) {
        let mut method = String::new();
        let mut path = String::new();
        for h in &headers {
            match h.name() {
                b":method" => method = String::from_utf8_lossy(h.value()).into_owned(),
                b":path" => path = String::from_utf8_lossy(h.value()).into_owned(),
                _ => {}
            }
        }

        let mut body = Vec::new();
        while let Some(frame) = recv.recv().await {
            if let InboundFrame::Body(chunk, fin) = frame {
                body.extend_from_slice(&chunk);
                if fin {
                    break;
                }
            }
        }

        let (status, resp_body) = match (method.as_str(), path.as_str()) {
            ("GET", "/hello") => (b"200", Bytes::from_static(b"hello over h3 rpk")),
            ("POST", "/echo") => (b"200", Bytes::from(body)),
            _ => (b"404", Bytes::from_static(b"not found")),
        };

        let _ = send
            .send(OutboundFrame::Headers(
                vec![h3::Header::new(b":status", status)],
                None,
            ))
            .await;
        let _ = send.send(OutboundFrame::Body(resp_body, true)).await;
    }
}

struct MockH2ConnectRpkProxy {
    addr: SocketAddr,
    rpk: TempRpk,
    _task: tokio::task::JoinHandle<()>,
}

impl MockH2ConnectRpkProxy {
    async fn start(authority_overrides: HashMap<String, SocketAddr>) -> Self {
        let rpk = TempRpk::generate();
        let acceptor = build_rpk_acceptor(&rpk, b"h2");
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let overrides = Arc::new(authority_overrides);

        let task = tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let acceptor = Arc::clone(&acceptor);
                let overrides = Arc::clone(&overrides);
                tokio::spawn(async move {
                    let Ok(tls) = tokio_boring::accept(&acceptor, tcp).await else {
                        return;
                    };
                    let io = TokioIo::new(tls);
                    let service = service_fn(move |req: Request<Incoming>| {
                        let overrides = Arc::clone(&overrides);
                        async move {
                            if req.method() != http::Method::CONNECT {
                                return Ok::<_, hyper::Error>(
                                    Response::builder()
                                        .status(StatusCode::METHOD_NOT_ALLOWED)
                                        .body(Full::new(Bytes::new()))
                                        .unwrap(),
                                );
                            }
                            let authority = req.uri().to_string();
                            let target_addr = overrides.get(&authority).copied();
                            let Ok(mut upstream) = (match target_addr {
                                Some(addr) => TcpStream::connect(addr).await,
                                None => TcpStream::connect(&authority).await,
                            }) else {
                                return Ok(Response::builder()
                                    .status(StatusCode::BAD_GATEWAY)
                                    .body(Full::new(Bytes::new()))
                                    .unwrap());
                            };

                            tokio::spawn(async move {
                                if let Ok(upgraded) = hyper::upgrade::on(req).await {
                                    let mut client_io = TokioIo::new(upgraded);
                                    let _ = tokio::io::copy_bidirectional(
                                        &mut client_io,
                                        &mut upstream,
                                    )
                                    .await;
                                }
                            });

                            Ok(Response::builder()
                                .status(StatusCode::OK)
                                .body(Full::new(Bytes::new()))
                                .unwrap())
                        }
                    });
                    let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                        .serve_connection(io, service)
                        .await;
                });
            }
        });

        Self {
            addr,
            rpk,
            _task: task,
        }
    }
}

fn make_ohttp_server_config() -> (Arc<ServerConfig>, Bytes) {
    let key_pair = derive_key_pair(KemId::X25519HkdfSha256, &[0x42; 32]);
    let mut server_config = ServerConfig::default();
    server_config
        .add_key_config(key_pair, vec![(KdfId::HkdfSha256, AeadId::AesGcm128)])
        .unwrap();
    let encoded_config = Bytes::from(encode_config(&server_config));
    (Arc::new(server_config), encoded_config)
}

async fn handle_ohttp_gateway_request(
    server_config: &ServerConfig,
    encrypted_body: Bytes,
) -> Bytes {
    let mut stream_buf: EmptyStreamBuf<std::io::Error> = StreamBuf::from(encrypted_body);
    let (req_ctx, resp_ctx) = decode_request_header(
        server_config,
        MESSAGE_BHTTP_REQUEST,
        MESSAGE_BHTTP_RESPONSE,
        &mut stream_buf,
    )
    .await
    .unwrap();
    let bhttp_req = req_ctx
        .decapsulate_non_chunked_content(&mut stream_buf)
        .await
        .unwrap();
    let bhttp_stream: EmptyStreamBuf<std::io::Error> = StreamBuf::from(bhttp_req);
    let inner_req = decode_request(bhttp_stream).await.unwrap();
    let inner_path = inner_req.uri().path().to_string();

    let inner_resp = Response::builder()
        .status(StatusCode::OK)
        .body(Full::new(Bytes::from(format!("ohttp-rpk:{inner_path}"))))
        .unwrap();
    let bhttp_resp: Bytes = encode_response(inner_resp)
        .try_collect::<Vec<Bytes>>()
        .await
        .unwrap()
        .concat()
        .into();
    let bhttp_resp_stream: EmptyStreamBuf<std::io::Error> = StreamBuf::from(bhttp_resp);
    resp_ctx
        .encapsulate_non_chunked_content(bhttp_resp_stream)
        .try_collect::<Vec<Bytes>>()
        .await
        .unwrap()
        .concat()
        .into()
}

struct MockH2OhttpRpkGateway {
    addr: SocketAddr,
    rpk: TempRpk,
    _task: tokio::task::JoinHandle<()>,
}

impl MockH2OhttpRpkGateway {
    async fn start(server_config: Arc<ServerConfig>, encoded_config: Bytes) -> Self {
        let rpk = TempRpk::generate();
        let acceptor = build_rpk_acceptor(&rpk, b"h2");
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let task = tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let acceptor = Arc::clone(&acceptor);
                let server_config = Arc::clone(&server_config);
                let encoded_config = encoded_config.clone();
                tokio::spawn(async move {
                    let Ok(tls) = tokio_boring::accept(&acceptor, tcp).await else {
                        return;
                    };
                    let io = TokioIo::new(tls);
                    let service = service_fn(move |req: Request<Incoming>| {
                        let server_config = Arc::clone(&server_config);
                        let encoded_config = encoded_config.clone();
                        async move {
                            let method = req.method().clone();
                            let path = req.uri().path().to_string();
                            let body = req.into_body().collect().await?.to_bytes();

                            let resp = match (method.as_str(), path.as_str()) {
                                ("GET", "/ohttp-config") => Response::builder()
                                    .status(StatusCode::OK)
                                    .header("content-type", "application/ohttp-keys")
                                    .body(Full::new(encoded_config))
                                    .unwrap(),
                                ("POST", "/gateway") => {
                                    let enc_resp =
                                        handle_ohttp_gateway_request(&server_config, body).await;
                                    Response::builder()
                                        .status(StatusCode::OK)
                                        .header("content-type", "message/ohttp-res")
                                        .body(Full::new(enc_resp))
                                        .unwrap()
                                }
                                _ => Response::builder()
                                    .status(StatusCode::NOT_FOUND)
                                    .body(Full::new(Bytes::new()))
                                    .unwrap(),
                            };
                            Ok::<_, hyper::Error>(resp)
                        }
                    });
                    let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                        .serve_connection(io, service)
                        .await;
                });
            }
        });

        Self {
            addr,
            rpk,
            _task: task,
        }
    }
}

struct MockH3OhttpRpkGateway {
    addr: SocketAddr,
    rpk: TempRpk,
    _task: tokio::task::JoinHandle<()>,
}

impl MockH3OhttpRpkGateway {
    async fn start(server_config: Arc<ServerConfig>, encoded_config: Bytes) -> Self {
        let rpk = TempRpk::generate();
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();

        let spki_path = rpk.pub_der_str();
        let key_path = rpk.key_pem_str();
        let tls_paths = TlsCertificatePaths {
            cert: &spki_path,
            private_key: &key_path,
            kind: CertificateKind::RawPublicKey,
        };
        let params =
            ConnectionParams::new_server(QuicSettings::default(), tls_paths, Hooks::default());

        let mut listeners = tokio_quiche::listen([socket], params, DefaultMetrics).unwrap();
        let mut accept_stream = listeners.pop().unwrap();

        let task = tokio::spawn(async move {
            while let Some(conn_res) = accept_stream.next().await {
                let Ok(conn) = conn_res else {
                    continue;
                };
                let (driver, mut controller) = ServerH3Driver::new(Http3Settings::default());
                conn.start(driver);

                let server_config = Arc::clone(&server_config);
                let encoded_config = encoded_config.clone();
                tokio::spawn(async move {
                    while let Some(event) = controller.event_receiver_mut().recv().await {
                        let ServerH3Event::Headers {
                            incoming_headers, ..
                        } = event
                        else {
                            continue;
                        };
                        let server_config = Arc::clone(&server_config);
                        let encoded_config = encoded_config.clone();
                        tokio::spawn(async move {
                            let mut method = String::new();
                            let mut path = String::new();
                            for h in &incoming_headers.headers {
                                match h.name() {
                                    b":method" => {
                                        method = String::from_utf8_lossy(h.value()).into_owned();
                                    }
                                    b":path" => {
                                        path = String::from_utf8_lossy(h.value()).into_owned();
                                    }
                                    _ => {}
                                }
                            }
                            let mut recv = incoming_headers.recv;
                            let mut send = incoming_headers.send;
                            let mut body = Vec::new();
                            while let Some(frame) = recv.recv().await {
                                if let InboundFrame::Body(chunk, fin) = frame {
                                    body.extend_from_slice(&chunk);
                                    if fin {
                                        break;
                                    }
                                }
                            }
                            let (status, resp_body) = match (method.as_str(), path.as_str()) {
                                ("GET", "/ohttp-config") => (b"200", encoded_config),
                                ("POST", "/gateway") => (
                                    b"200",
                                    handle_ohttp_gateway_request(&server_config, Bytes::from(body))
                                        .await,
                                ),
                                _ => (b"404", Bytes::new()),
                            };
                            let _ = send
                                .send(OutboundFrame::Headers(
                                    vec![h3::Header::new(b":status", status)],
                                    None,
                                ))
                                .await;
                            let _ = send.send(OutboundFrame::Body(resp_body, true)).await;
                        });
                    }
                });
            }
        });

        Self {
            addr,
            rpk,
            _task: task,
        }
    }
}

#[tokio::test]
async fn test_h2_rpk_pem_and_der_succeed() {
    let server = MockH2RpkServer::start(b"h2").await;

    // PEM SPKI
    let get_args = Args {
        url: format!("https://rpk.internal:{}/hello", server.addr.port()),
        rpk: Some(server.rpk.pub_pem_str()),
        resolve: vec![ResolveOverride {
            host: "rpk.internal".into(),
            port: server.addr.port(),
            addresses: vec![server.addr],
        }],
        ..Default::default()
    };
    let resp = raw_run(get_args).await.expect("H2 RPK PEM GET failed");
    assert_eq!(resp.status, 200);
    assert_eq!(resp.version, Version::HTTP_2);
    assert_eq!(resp.body_as_string_lossy(), "hello over rpk");

    // Raw DER SPKI + POST
    let post_args = Args {
        url: format!("https://rpk.internal:{}/echo", server.addr.port()),
        data: Some("rpk-der-payload".into()),
        rpk: Some(server.rpk.pub_der_str()),
        resolve: vec![ResolveOverride {
            host: "rpk.internal".into(),
            port: server.addr.port(),
            addresses: vec![server.addr],
        }],
        ..Default::default()
    };
    let resp = raw_run(post_args).await.expect("H2 RPK DER POST failed");
    assert_eq!(resp.status, 200);
    assert_eq!(resp.version, Version::HTTP_2);
    assert_eq!(resp.body_as_string_lossy(), "rpk-der-payload");
}

#[tokio::test]
async fn test_h2_rpk_mismatch_fails() {
    let server = MockH2RpkServer::start(b"h2").await;
    let wrong_rpk = TempRpk::generate();

    let args = Args {
        url: format!("https://rpk.internal:{}/hello", server.addr.port()),
        rpk: Some(wrong_rpk.pub_pem_str()),
        resolve: vec![ResolveOverride {
            host: "rpk.internal".into(),
            port: server.addr.port(),
            addresses: vec![server.addr],
        }],
        ..Default::default()
    };
    let err = raw_run(args)
        .await
        .expect_err("Expected H2 RPK mismatch to fail");
    assert!(
        format!("{err:?}").contains("TLS handshake failed"),
        "unexpected error: {err:?}"
    );
}

#[tokio::test]
async fn test_h2_rpk_rejects_x509_only_server() {
    let cert = TempX509Cert::generate(&["x509.internal", "localhost"]);
    let acceptor = build_x509_acceptor(&cert, b"h2");
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let _task = tokio::spawn(async move {
        if let Ok((tcp, _)) = listener.accept().await {
            let _ = tokio_boring::accept(&acceptor, tcp).await;
        }
    });

    let expected_rpk = TempRpk::generate();
    let args = Args {
        url: format!("https://x509.internal:{}/hello", addr.port()),
        rpk: Some(expected_rpk.pub_pem_str()),
        resolve: vec![ResolveOverride {
            host: "x509.internal".into(),
            port: addr.port(),
            addresses: vec![addr],
        }],
        ..Default::default()
    };
    let err = raw_run(args)
        .await
        .expect_err("Expected RPK client to reject X.509-only server");
    assert!(
        format!("{err:?}").contains("TLS handshake failed"),
        "unexpected error: {err:?}"
    );
}

#[tokio::test]
async fn test_h3_rpk_pem_and_der_succeed() {
    let server = MockH3RpkServer::start().await;

    let get_args = Args {
        url: format!("https://rpk-h3.internal:{}/hello", server.addr.port()),
        http3: true,
        rpk: Some(server.rpk.pub_pem_str()),
        resolve: vec![ResolveOverride {
            host: "rpk-h3.internal".into(),
            port: server.addr.port(),
            addresses: vec![server.addr],
        }],
        ..Default::default()
    };
    let resp = raw_run(get_args).await.expect("H3 RPK PEM GET failed");
    assert_eq!(resp.status, 200);
    assert_eq!(resp.version, Version::HTTP_3);
    assert_eq!(resp.body_as_string_lossy(), "hello over h3 rpk");

    let post_args = Args {
        url: format!("https://rpk-h3.internal:{}/echo", server.addr.port()),
        http3: true,
        data: Some("h3-rpk-der-payload".into()),
        rpk: Some(server.rpk.pub_der_str()),
        resolve: vec![ResolveOverride {
            host: "rpk-h3.internal".into(),
            port: server.addr.port(),
            addresses: vec![server.addr],
        }],
        ..Default::default()
    };
    let resp = raw_run(post_args).await.expect("H3 RPK DER POST failed");
    assert_eq!(resp.status, 200);
    assert_eq!(resp.version, Version::HTTP_3);
    assert_eq!(resp.body_as_string_lossy(), "h3-rpk-der-payload");
}

#[tokio::test]
async fn test_h3_rpk_mismatch_fails() {
    let server = MockH3RpkServer::start().await;
    let wrong_rpk = TempRpk::generate();

    let args = Args {
        url: format!("https://rpk-h3.internal:{}/hello", server.addr.port()),
        http3: true,
        rpk: Some(wrong_rpk.pub_pem_str()),
        resolve: vec![ResolveOverride {
            host: "rpk-h3.internal".into(),
            port: server.addr.port(),
            addresses: vec![server.addr],
        }],
        ..Default::default()
    };
    assert!(
        raw_run(args).await.is_err(),
        "Expected H3 RPK mismatch to fail"
    );
}

#[tokio::test]
async fn test_h2_and_h3_invalid_rpk_file_fails_cleanly() {
    let missing_path = unique_temp_path("does-not-exist.pub")
        .to_string_lossy()
        .into_owned();

    let h3_args = Args {
        url: "https://rpk-h3.internal:443/hello".into(),
        http3: true,
        rpk: Some(missing_path.clone()),
        ..Default::default()
    };
    let err = raw_run(h3_args)
        .await
        .expect_err("Expected missing RPK file to fail for H3");
    assert!(
        format!("{err:?}").contains("Failed to read Raw Public Key file"),
        "unexpected H3 error: {err:?}"
    );
}

#[tokio::test]
async fn test_h2_connect_proxy_and_target_both_rpk() {
    let target = MockH2RpkServer::start(b"h2").await;
    let mut overrides = HashMap::new();
    overrides.insert(
        format!("target.internal:{}", target.addr.port()),
        target.addr,
    );
    let proxy = MockH2ConnectRpkProxy::start(overrides).await;

    let args = Args {
        url: format!("https://target.internal:{}/hello", target.addr.port()),
        proxy: Some(format!("https://proxy.internal:{}", proxy.addr.port())),
        proxy_rpk: Some(proxy.rpk.pub_pem_str()),
        rpk: Some(target.rpk.pub_der_str()),
        resolve: vec![ResolveOverride {
            host: "proxy.internal".into(),
            port: proxy.addr.port(),
            addresses: vec![proxy.addr],
        }],
        ..Default::default()
    };
    let resp = raw_run(args)
        .await
        .expect("H2 CONNECT with proxy RPK + target RPK failed");
    assert_eq!(resp.status, 200);
    assert_eq!(resp.version, Version::HTTP_2);
    assert_eq!(resp.body_as_string_lossy(), "hello over rpk");

    // Wrong proxy RPK must fail
    let wrong_rpk = TempRpk::generate();
    let bad_args = Args {
        url: format!("https://target.internal:{}/hello", target.addr.port()),
        proxy: Some(format!("https://proxy.internal:{}", proxy.addr.port())),
        proxy_rpk: Some(wrong_rpk.pub_pem_str()),
        rpk: Some(target.rpk.pub_der_str()),
        resolve: vec![ResolveOverride {
            host: "proxy.internal".into(),
            port: proxy.addr.port(),
            addresses: vec![proxy.addr],
        }],
        ..Default::default()
    };
    assert!(
        raw_run(bad_args).await.is_err(),
        "Expected wrong --proxy-rpk to fail"
    );
}

#[tokio::test]
async fn test_ohttp_rpk_proxy_and_first_hop_h2() {
    let (server_config, encoded_config) = make_ohttp_server_config();
    let gateway =
        MockH2OhttpRpkGateway::start(Arc::clone(&server_config), encoded_config.clone()).await;
    let relay = MockH2OhttpRpkGateway::start(server_config, encoded_config).await;

    let args = Args {
        url: "https://origin.example/secret".into(),
        ohttp: true,
        proxy: Some(format!("https://gateway.internal:{}", gateway.addr.port())),
        proxy_rpk: Some(gateway.rpk.pub_pem_str()),
        first_hop: Some(format!(
            "https://relay.internal:{}/gateway",
            relay.addr.port()
        )),
        first_hop_rpk: Some(relay.rpk.pub_der_str()),
        resolve: vec![
            ResolveOverride {
                host: "gateway.internal".into(),
                port: gateway.addr.port(),
                addresses: vec![gateway.addr],
            },
            ResolveOverride {
                host: "relay.internal".into(),
                port: relay.addr.port(),
                addresses: vec![relay.addr],
            },
        ],
        ..Default::default()
    };

    let resp = raw_run(args)
        .await
        .expect("OHTTP H2 with proxy RPK and first-hop RPK failed");
    assert_eq!(resp.status, 200);
    assert_eq!(resp.body_as_string_lossy(), "ohttp-rpk:/secret");
}

#[tokio::test]
async fn test_ohttp_rpk_proxy_h3() {
    let (server_config, encoded_config) = make_ohttp_server_config();
    let gateway = MockH3OhttpRpkGateway::start(server_config, encoded_config).await;

    let args = Args {
        url: "https://origin.example/h3-secret".into(),
        ohttp: true,
        proxy: Some(format!("https://gateway.internal:{}", gateway.addr.port())),
        proxy_http3: true,
        proxy_rpk: Some(gateway.rpk.pub_pem_str()),
        resolve: vec![ResolveOverride {
            host: "gateway.internal".into(),
            port: gateway.addr.port(),
            addresses: vec![gateway.addr],
        }],
        ..Default::default()
    };

    let resp = raw_run(args).await.expect("OHTTP H3 with proxy RPK failed");
    assert_eq!(resp.status, 200);
    assert_eq!(resp.body_as_string_lossy(), "ohttp-rpk:/h3-secret");
}
