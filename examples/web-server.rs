use axum::{
    extract::{Request, State},
    http::{header::HeaderValue, Method, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::get,
    Json, Router,
};
use rand::seq::IteratorRandom;
use serde_json::{json, Value};
use slauth::{
    base64::*,
    webauthn::{
        error::{CredentialError as CredE, Error::CredentialError},
        proto::{
            constants::WEBAUTHN_CHALLENGE_LENGTH,
            raw_message::CredentialPublicKey,
            web_message::{PublicKeyCredential, PublicKeyCredentialCreationOptions, PublicKeyCredentialRequestOptions},
        },
        server::{CredentialCreationBuilder, CredentialCreationVerifier, CredentialRequestBuilder, CredentialRequestVerifier},
    },
};
use std::{
    collections::HashMap,
    sync::{Arc, RwLock},
};

struct TestController {
    creds: RwLock<HashMap<String, (CredentialPublicKey, u32)>>,
    reg_contexts: RwLock<HashMap<String, PublicKeyCredentialCreationOptions>>,
    sign_contexts: RwLock<HashMap<String, PublicKeyCredentialRequestOptions>>,
}

impl TestController {
    pub fn new() -> Self {
        TestController {
            creds: RwLock::new(HashMap::new()),
            reg_contexts: RwLock::new(HashMap::new()),
            sign_contexts: RwLock::new(HashMap::new()),
        }
    }
}

#[derive(Debug)]
enum TestError {
    Slauth(slauth::webauthn::error::Error),
    Internal,
}

impl From<slauth::webauthn::error::Error> for TestError {
    fn from(e: slauth::webauthn::error::Error) -> Self {
        TestError::Slauth(e)
    }
}

impl IntoResponse for TestError {
    fn into_response(self) -> Response {
        match self {
            TestError::Slauth(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
            TestError::Internal => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
        }
    }
}

type AppState = Arc<TestController>;

async fn register_request(State(this): State<AppState>) -> Result<Json<Value>, TestError> {
    let uuid = BASE64.encode("e1aea4d6-d2ee-4218-9f1c-5ccddadaa1a7");
    let builder = CredentialCreationBuilder::new()
        .challenge(gen_challenge(WEBAUTHN_CHALLENGE_LENGTH))
        .user(uuid.clone(), "lfauvel@devolutions.net".to_string(), "Luc Fauvel".to_string(), None)
        .rp("localhost".to_string(), None, Some("localhost".to_string()))
        .build();

    match builder {
        Ok(pubkey) => {
            if let Ok(mut contexts) = this.reg_contexts.write() {
                contexts.insert(uuid, pubkey.clone());
            }
            Ok(Json(json!({ "publicKey": pubkey })))
        }
        Err(e) => {
            dbg!(e);
            Err(TestError::Internal)
        }
    }
}

async fn complete_register(State(this): State<AppState>, Json(cred): Json<PublicKeyCredential>) -> Result<(), TestError> {
    let uuid = BASE64.encode("e1aea4d6-d2ee-4218-9f1c-5ccddadaa1a7");
    if let Some(context) = this.reg_contexts.read().expect("should be ok").get(&uuid) {
        let mut verifier = CredentialCreationVerifier::new(cred.clone(), context.clone(), "http://localhost");
        if let Ok(result) = verifier.verify() {
            this.creds.write().unwrap().insert(cred.id, (result.public_key, result.sign_count));
        }
    }

    Ok(())
}

async fn sign_request(State(this): State<AppState>) -> Result<Json<Value>, TestError> {
    let mut builder = CredentialRequestBuilder::new()
        .rp("localhost".to_string())
        .challenge(gen_challenge(WEBAUTHN_CHALLENGE_LENGTH));
    let uuid = BASE64.encode("e1aea4d6-d2ee-4218-9f1c-5ccddadaa1a7");
    for (cred, _) in this.creds.read().unwrap().iter() {
        builder = builder.allow_credential(cred.clone());
    }
    match builder.build() {
        Ok(pubkey) => {
            this.sign_contexts.write().unwrap().insert(uuid, pubkey.clone());
            Ok(Json(json!({ "publicKey": pubkey })))
        }
        Err(e) => {
            dbg!(e);
            Err(TestError::Internal)
        }
    }
}

async fn complete_sign(State(this): State<AppState>, Json(cred): Json<PublicKeyCredential>) -> Result<(StatusCode, String), TestError> {
    let uuid = BASE64.encode("e1aea4d6-d2ee-4218-9f1c-5ccddadaa1a7");

    let ctx_lock = this
        .sign_contexts
        .read()
        .map_err(|_| CredentialError(CredE::Other("Synchronization error".to_string())))?;
    let context = ctx_lock
        .get(&uuid)
        .ok_or(CredentialError(CredE::Other("Context not found".to_string())))?;

    let creds_lock = this
        .creds
        .read()
        .map_err(|_| CredentialError(CredE::Other("Synchronization error".to_string())))?;
    let (cred_pub, sign_count) = creds_lock
        .get(&cred.id)
        .ok_or(CredentialError(CredE::Other("Credential not found".to_string())))?;

    let mut verifier = CredentialRequestVerifier::new(
        cred,
        cred_pub.clone(),
        context.clone(),
        "http://localhost",
        uuid.as_bytes(),
        *sign_count,
    );
    let res = verifier.verify()?;
    this.creds.write().unwrap().insert(uuid, (cred_pub.clone(), res.sign_count));
    Ok((StatusCode::OK, "it works".to_string()))
}

async fn cors_middleware(req: Request, next: Next) -> Response {
    let headers = req.headers().clone();
    let is_auth = req.uri().path().contains("/auth");

    let mut res = if req.method() == Method::OPTIONS {
        let mut res = StatusCode::NO_CONTENT.into_response();
        let res_headers = res.headers_mut();
        res_headers.insert(
            "Access-Control-Allow-Methods",
            HeaderValue::from_static("GET, POST, PUT, DELETE, PATCH, OPTIONS"),
        );
        res_headers.insert("Access-Control-Allow-Headers", HeaderValue::from_static("Auth-ID, WWW-Authenticate, auth-id, www-authenticate, authorization, Authorization, Origin, origin, Set-Cookie, set-cookie, Cookie, cookie, Code, Content-Type, content-type"));
        res
    } else {
        next.run(req).await
    };

    let res_headers = res.headers_mut();

    if let Some(origin) = headers.get("Origin").filter(|c| c.to_str().is_ok()) {
        res_headers.insert("Access-Control-Allow-Origin", origin.clone());
    } else {
        res_headers.insert("Access-Control-Allow-Origin", HeaderValue::from_static("*"));
    }

    res_headers.insert("Access-Control-Expose-Headers", HeaderValue::from_static("Auth-ID, WWW-Authenticate, auth-id, www-authenticate, authorization, Authorization, Origin, origin, Set-Cookie, set-cookie, Cookie, cookie"));

    if is_auth {
        res_headers.insert("Access-Control-Allow-Credentials", HeaderValue::from_static("true"));
    }

    res
}

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let app = Router::new()
        .route("/webauthn/register", get(register_request).post(complete_register))
        .route("/webauthn/sign", get(sign_request).post(complete_sign))
        .with_state(Arc::new(TestController::new()))
        .layer(middleware::from_fn(cors_middleware));

    let listener = tokio::net::TcpListener::bind("0.0.0.0:12345").await?;
    axum::serve(listener, app).await
}

pub fn gen_challenge(len: usize) -> String {
    let charset = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

    let mut rng = rand::rng();
    let value = (0..len)
        .map(|_| charset.chars().choose(&mut rng).unwrap() as u8)
        .collect::<Vec<u8>>();
    BASE64_URLSAFE_NOPAD.encode(value.as_slice())
}
