/**
 * Enhances the server-rendered passkey registration ceremony.
 */
(function () {
  'use strict';

  function decodeBase64URL(value) {
    var padded = value.replace(/-/g, '+').replace(/_/g, '/');
    while (padded.length % 4) padded += '=';
    var binary = window.atob(padded);
    var bytes = new Uint8Array(binary.length);
    for (var index = 0; index < binary.length; index += 1) bytes[index] = binary.charCodeAt(index);
    return bytes;
  }

  function encodeBase64URL(value) {
    var bytes = new Uint8Array(value);
    var binary = '';
    for (var index = 0; index < bytes.length; index += 1) binary += String.fromCharCode(bytes[index]);
    return window.btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
  }

  function decodeCreationOptions(options) {
    options.challenge = decodeBase64URL(options.challenge);
    options.user.id = decodeBase64URL(options.user.id);
    (options.excludeCredentials || []).forEach(function (credential) {
      credential.id = decodeBase64URL(credential.id);
    });
    return options;
  }

  function credentialJSON(credential) {
    if (typeof credential.toJSON === 'function') return credential.toJSON();
    var response = credential.response;
    var result = {
      id: credential.id,
      rawId: encodeBase64URL(credential.rawId),
      type: credential.type,
      response: {
        attestationObject: encodeBase64URL(response.attestationObject),
        clientDataJSON: encodeBase64URL(response.clientDataJSON)
      },
      clientExtensionResults: credential.getClientExtensionResults()
    };
    if (typeof response.getTransports === 'function') result.response.transports = response.getTransports();
    return result;
  }

  function initializeRegistration() {
    var section = document.querySelector('[data-passkey-registration]');
    if (!section) return;
    var status = section.querySelector('[data-passkey-status]');
    if (!navigator.credentials || typeof navigator.credentials.create !== 'function') {
      status.textContent = section.getAttribute('data-unsupported');
      return;
    }

    var options;
    try {
      options = decodeCreationOptions(JSON.parse(section.getAttribute('data-options')));
    } catch (error) {
      status.textContent = section.getAttribute('data-start-error');
      return;
    }

    navigator.credentials.create({ publicKey: options }).then(function (credential) {
      if (!credential) throw new Error('No passkey was created.');
      var form = section.querySelector('[data-passkey-complete]');
      form.querySelector('input[name="credential"]').value = JSON.stringify(credentialJSON(credential));
      status.textContent = section.getAttribute('data-waiting');
      form.hidden = false;
      HTMLFormElement.prototype.submit.call(form);
    }).catch(function () {
      status.textContent = section.getAttribute('data-failed');
    });
  }

  function decodeRequestOptions(options) {
    options.challenge = decodeBase64URL(options.challenge);
    (options.allowCredentials || []).forEach(function (credential) {
      credential.id = decodeBase64URL(credential.id);
    });
    return options;
  }

  function assertionJSON(credential) {
    if (typeof credential.toJSON === 'function') return credential.toJSON();
    return {
      id: credential.id,
      rawId: encodeBase64URL(credential.rawId),
      type: credential.type,
      response: {
        authenticatorData: encodeBase64URL(credential.response.authenticatorData),
        clientDataJSON: encodeBase64URL(credential.response.clientDataJSON),
        signature: encodeBase64URL(credential.response.signature),
        userHandle: credential.response.userHandle ? encodeBase64URL(credential.response.userHandle) : null
      },
      clientExtensionResults: credential.getClientExtensionResults()
    };
  }

  function initializePasskeyLogin() {
    var section = document.querySelector('[data-passkey-login]');
    if (!section) return;
    var button = section.querySelector('[data-passkey-login-button]');
    var status = section.querySelector('[data-passkey-login-status]');
    button.addEventListener('click', function () {
      if (!navigator.credentials || typeof navigator.credentials.get !== 'function') {
        status.textContent = section.getAttribute('data-unsupported');
        return;
      }
      button.disabled = true;
      status.textContent = section.getAttribute('data-waiting');
      var userID = section.getAttribute('data-user-id') || '';
      var challengeOptions = { method: 'POST', headers: { 'Accept': 'application/json' } };
      if (userID) {
        challengeOptions.headers['Content-Type'] = 'application/x-www-form-urlencoded';
        challengeOptions.body = new URLSearchParams({ user_id: userID });
      }
      fetch(section.getAttribute('data-auth-base') + '/passkey/challenge', challengeOptions)
        .then(function (response) { if (!response.ok) throw new Error('Challenge failed'); return response.json(); })
        .then(function (result) {
          var data = result.data || result;
          return navigator.credentials.get({ publicKey: decodeRequestOptions(data.public_key) }).then(function (credential) {
            return fetch(section.getAttribute('data-auth-base') + '/passkey/verify', {
              method: 'POST',
              headers: { 'Content-Type': 'application/x-www-form-urlencoded', 'Accept': 'text/html' },
              body: new URLSearchParams({ challenge_id: data.challenge_id, credential: JSON.stringify(assertionJSON(credential)) })
            });
          });
        })
        .then(function (response) {
          if (!response.ok) throw new Error('Passkey verification failed');
          window.location.assign(response.url || '/users/');
        })
        .catch(function () {
          status.textContent = section.getAttribute('data-failed');
          button.disabled = false;
        });
    });
  }

  function initializeRecoveryRegeneration() {
    var form = document.querySelector('[data-recovery-regenerate][data-passkey-only="true"]');
    if (!form) return;
    var status = form.querySelector('[data-recovery-status]');
    form.addEventListener('submit', function (event) {
      event.preventDefault();
      if (!navigator.credentials || typeof navigator.credentials.get !== 'function') {
        status.textContent = form.getAttribute('data-unsupported');
        return;
      }
      status.textContent = form.getAttribute('data-waiting');
      fetch(form.getAttribute('data-challenge-url') || '/users/security/reauth/passkey/challenge', {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded', 'Accept': 'application/json' },
        body: new URLSearchParams({ csrf_token: form.querySelector('[name="csrf_token"]').value })
      }).then(function (response) {
        if (!response.ok) throw new Error('Challenge failed');
        return response.json();
      }).then(function (result) {
        var data = result.data || result;
        return navigator.credentials.get({ publicKey: decodeRequestOptions(data.public_key) }).then(function (credential) {
          if (!credential) throw new Error('No credential');
          form.querySelector('[name="challenge_id"]').value = data.challenge_id;
          form.querySelector('[name="credential"]').value = JSON.stringify(assertionJSON(credential));
        });
      }).then(function () {
        status.textContent = form.getAttribute('data-processing');
        HTMLFormElement.prototype.submit.call(form);
      }).catch(function () {
        status.textContent = form.getAttribute('data-failed');
      });
    });
  }

  function initialize() {
    initializeRegistration();
    initializePasskeyLogin();
    initializeRecoveryRegeneration();
  }
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', initialize);
  else initialize();
}());
