/*
 * Copyright © 2018 Sven Ruppert (sven.ruppert@gmail.com)
 *
 * Licensed under the EUPL, Version 1.2 or - as soon they will be
 * approved by the European Commission - subsequent versions of the
 * EUPL (the "Licence"); You may not use this work except in
 * compliance with the Licence. You may obtain a copy of the Licence at:
 *
 * https://joinup.ec.europa.eu/software/page/eupl
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the Licence is distributed on an "AS IS" basis,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the Licence for the specific language governing permissions and
 * limitations under the Licence.
 */

/*
 * jCustos WebAuthn bridge (00.86.00, S4b; Architecture-WebAuthn 7.1).
 *
 * The server hands the options JSON of jCustos (WebAuthn Level 3 JSON form, binary values as
 * base64url) to create() or get(); the bridge calls navigator.credentials and answers with ONE
 * string, so that the server needs no JSON library to read the outcome:
 *
 *   "ok:<PublicKeyCredential as JSON>"   the authenticator answered
 *   "error:cancelled"                     NotAllowedError / AbortError (user cancelled, timeout)
 *   "error:invalid-state"                 InvalidStateError (key already registered)
 *   "error:unsupported"                   no WebAuthn in this browser
 *   "error:insecure-context"              not a secure context (HTTPS, or localhost)
 *   "error:failed"                        anything else
 *
 * Nothing secret is logged. The bridge never decides anything: the server verifies the answer.
 */

const OK = 'ok:';
const ERROR = 'error:';

function toBase64Url(buffer) {
  const bytes = new Uint8Array(buffer);
  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function fromBase64Url(text) {
  const base64 = text.replace(/-/g, '+').replace(/_/g, '/');
  const padded = base64 + '='.repeat((4 - (base64.length % 4)) % 4);
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes.buffer;
}

/** Removes null members: the WebIDL parsers reject null where a member is optional. */
function withoutNulls(value) {
  if (Array.isArray(value)) {
    return value.map(withoutNulls);
  }
  if (value !== null && typeof value === 'object') {
    const copy = {};
    for (const [key, member] of Object.entries(value)) {
      if (member !== null && member !== undefined) {
        copy[key] = withoutNulls(member);
      }
    }
    return copy;
  }
  return value;
}

function descriptors(list) {
  return (list || []).map((descriptor) => ({ ...descriptor, id: fromBase64Url(descriptor.id) }));
}

/** Fallback of PublicKeyCredential.parseCreationOptionsFromJSON for older browsers. */
function creationOptions(json) {
  if (typeof PublicKeyCredential.parseCreationOptionsFromJSON === 'function') {
    return PublicKeyCredential.parseCreationOptionsFromJSON(json);
  }
  return {
    ...json,
    challenge: fromBase64Url(json.challenge),
    user: { ...json.user, id: fromBase64Url(json.user.id) },
    excludeCredentials: descriptors(json.excludeCredentials),
  };
}

/** Fallback of PublicKeyCredential.parseRequestOptionsFromJSON for older browsers. */
function requestOptions(json) {
  if (typeof PublicKeyCredential.parseRequestOptionsFromJSON === 'function') {
    return PublicKeyCredential.parseRequestOptionsFromJSON(json);
  }
  return {
    ...json,
    challenge: fromBase64Url(json.challenge),
    allowCredentials: descriptors(json.allowCredentials),
  };
}

/** Fallback of PublicKeyCredential.toJSON() for older browsers. */
function credentialJson(credential) {
  if (typeof credential.toJSON === 'function') {
    return JSON.stringify(credential.toJSON());
  }
  const response = credential.response;
  const json = {
    id: credential.id,
    rawId: toBase64Url(credential.rawId),
    type: credential.type,
    authenticatorAttachment: credential.authenticatorAttachment || undefined,
    clientExtensionResults: credential.getClientExtensionResults(),
    response: { clientDataJSON: toBase64Url(response.clientDataJSON) },
  };
  if (response.attestationObject) {
    json.response.attestationObject = toBase64Url(response.attestationObject);
    if (typeof response.getTransports === 'function') {
      json.response.transports = response.getTransports();
    }
  } else {
    json.response.authenticatorData = toBase64Url(response.authenticatorData);
    json.response.signature = toBase64Url(response.signature);
    if (response.userHandle) {
      json.response.userHandle = toBase64Url(response.userHandle);
    }
  }
  return JSON.stringify(json);
}

function failure(error) {
  switch (error && error.name) {
    case 'NotAllowedError':
    case 'AbortError':
      return ERROR + 'cancelled';
    case 'InvalidStateError':
      return ERROR + 'invalid-state';
    case 'NotSupportedError':
      return ERROR + 'unsupported';
    case 'SecurityError':
      return ERROR + 'insecure-context';
    default:
      return ERROR + 'failed';
  }
}

function precondition() {
  if (!window.isSecureContext) {
    return ERROR + 'insecure-context';
  }
  if (!window.PublicKeyCredential || !navigator.credentials) {
    return ERROR + 'unsupported';
  }
  return null;
}

async function run(ceremony) {
  const refused = precondition();
  if (refused) {
    return refused;
  }
  try {
    const credential = await ceremony();
    return credential ? OK + credentialJson(credential) : ERROR + 'cancelled';
  } catch (error) {
    return failure(error);
  }
}

window.jcustosWebAuthn = {
  /** navigator.credentials.create() with the creation options JSON of jCustos. */
  create(optionsJson) {
    return run(() => navigator.credentials.create({
      publicKey: creationOptions(withoutNulls(JSON.parse(optionsJson))),
    }));
  },

  /** navigator.credentials.get() with the request options JSON of jCustos. */
  get(optionsJson) {
    return run(() => navigator.credentials.get({
      publicKey: requestOptions(withoutNulls(JSON.parse(optionsJson))),
    }));
  },
};
