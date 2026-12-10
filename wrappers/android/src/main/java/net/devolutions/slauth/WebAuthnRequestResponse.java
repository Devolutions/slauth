package net.devolutions.slauth;

import java.io.IOException;

public class WebAuthnRequestResponse extends RustObject {
    static {
        System.loadLibrary("slauth");
    }

    public WebAuthnRequestResponse(byte[] credentialId, String requestJson, String origin, byte attestationFlags, byte[] userHandle, String privateKey) throws Exception {
        this(credentialId, requestJson, origin, attestationFlags, userHandle, privateKey, null);
    }

    /**
     * @param clientDataHash the SHA-256 of the clientDataJSON the caller built itself, e.g. Credential Manager's
     *                       {@code BeginGetCredentialRequest} option {@code getClientDataHash()} when a browser calls.
     *                       The signature then covers this hash, and the returned clientDataJSON is slauth's own,
     *                       which the browser replaces with the one it hashed. Pass {@code null} to have slauth
     *                       build and hash the clientDataJSON as before.
     */
    public WebAuthnRequestResponse(byte[] credentialId, String requestJson, String origin, byte attestationFlags, byte[] userHandle, String privateKey, byte[] clientDataHash) throws Exception {
        this.raw = JNA.INSTANCE.generate_credential_request_response_with_client_data_hash(credentialId, credentialId.length, requestJson, origin, attestationFlags, userHandle, userHandle.length, privateKey, clientDataHash, clientDataHash == null ? 0 : clientDataHash.length);
        if (this.raw == null) {
            throw new Exception();
        }

        String json = this.getJson();
        if (json == null || json.isEmpty()) {
            throw new Exception(this.getError());
        }
    }

    public String getJson() {
        return JNA.INSTANCE.get_json_from_request_response(raw);
    }

    public String getError() {
        return JNA.INSTANCE.get_error_from_request_response(raw);
    }

    @Override
    public void close() throws IOException {
        JNA.INSTANCE.response_free(raw);
    }
}
