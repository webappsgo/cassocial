/**
 * Cassocial application enhancements.
 * Core navigation, forms, theme selection, and content remain server rendered.
 */
(function () {
  'use strict';

  function previewTheme(theme) {
    if (theme !== 'dark' && theme !== 'light' && theme !== 'auto') return;
    document.documentElement.setAttribute('data-theme', theme);
  }

  function initThemePreview() {
    document.querySelectorAll('[data-js-theme-toggle]').forEach(function (button) {
      button.addEventListener('click', function () {
        var form = button.closest('form');
        var input = form && form.querySelector('input[name="theme"]');
        if (input) previewTheme(input.value);
      });
    });

    document.querySelectorAll('form input[name="theme"]').forEach(function (input) {
      input.addEventListener('change', function () {
        previewTheme(input.value);
      });
    });
  }

  function initAlertDismissal() {
    document.addEventListener('click', function (event) {
      var button = event.target.closest('[data-js-alert-close]');
      if (!button) return;
      var alert = button.closest('.alert');
      if (alert) alert.remove();
    });
  }

  function initClipboard() {
    document.querySelectorAll('[data-js-copy]').forEach(function (button) {
      button.addEventListener('click', function () {
        var text = button.getAttribute('data-copy');
        if (text === null) {
          var section = button.closest('.section-card');
          var value = section && section.querySelector('.copy-value');
          text = value ? value.textContent.trim() : '';
        }
        if (!text) {
          announceCopyResult(button, false);
          return;
        }
        copyText(text, button);
      });
    });
  }

  function initCookiePreferences() {
    document.querySelectorAll('[data-js-cookie-preferences]').forEach(function (link) {
      link.addEventListener('click', function (event) {
        var dialog = document.getElementById('cookie-preferences-modal');
        if (!dialog || typeof dialog.showModal !== 'function') return;
        event.preventDefault();
        dialog.showModal();
      });
    });
  }

  function initComponentStatePreviews() {
    document.querySelectorAll('[data-js-indeterminate]').forEach(function (input) {
      input.indeterminate = true;
    });
    document.querySelectorAll('dialog[data-js-open-modal]').forEach(function (dialog) {
      if (!dialog.open && typeof dialog.showModal === 'function') dialog.showModal();
    });
    document.querySelectorAll('[popover][data-js-open-popover]').forEach(function (popover) {
      if (typeof popover.showPopover === 'function' && !popover.matches(':popover-open')) popover.showPopover();
    });
  }

  function initSubmitState() {
    var controlStates = new WeakMap();

    function setBusy(form, busy) {
      Array.from(form.elements).filter(function (control) {
        return control.type === 'submit';
      }).forEach(function (control) {
        if (busy) {
          if (controlStates.has(control)) return;
          var isButton = control instanceof HTMLButtonElement;
          var state = {
            minWidth: control.style.minWidth,
            width: control.getBoundingClientRect().width,
            isButton: isButton,
            value: isButton ? null : control.value,
            ariaLabel: control.getAttribute('aria-label'),
            children: isButton ? Array.from(control.childNodes).map(function (node) { return node.cloneNode(true); }) : null,
            indicator: null
          };
          controlStates.set(control, state);
          if (state.width > 0) control.style.minWidth = state.width + 'px';
          control.setAttribute('aria-busy', 'true');
          control.setAttribute('aria-disabled', 'true');

          var loadingText = control.getAttribute('data-loading-text');
          if (isButton && loadingText) {
            control.textContent = loadingText;
          } else if (!isButton && loadingText) {
            control.setAttribute('aria-label', loadingText);
            var indicator = document.createElement('span');
            indicator.className = 'cluster';
            indicator.setAttribute('aria-hidden', 'true');
            var spinner = document.createElement('span');
            spinner.className = 'spinner';
            var label = document.createElement('span');
            label.className = 'status-text';
            label.textContent = loadingText;
            indicator.append(spinner, label);
            state.indicator = indicator;
            control.insertAdjacentElement('afterend', indicator);
          }
          return;
        }

        var state = controlStates.get(control);
        if (!state) return;
        control.removeAttribute('aria-busy');
        control.removeAttribute('aria-disabled');
        control.style.minWidth = state.minWidth;
        if (state.ariaLabel === null) control.removeAttribute('aria-label');
        else control.setAttribute('aria-label', state.ariaLabel);
        if (state.indicator && state.indicator.isConnected) state.indicator.remove();
        if (state.isButton) control.replaceChildren.apply(control, state.children);
        else control.value = state.value;
        controlStates.delete(control);
      });
      if (busy) form.dataset.submitting = 'true';
      else delete form.dataset.submitting;
    }

    document.addEventListener('submit', function (event) {
      var form = event.target;
      if (!(form instanceof HTMLFormElement)) return;
      if (String(form.getAttribute('method') || form.method).toLowerCase() === 'dialog') return;
      if (form.dataset.submitting === 'true') {
        event.preventDefault();
        event.stopImmediatePropagation();
        return;
      }
      setBusy(form, true);
    }, true);

    window.addEventListener('pageshow', function (event) {
      if (!event.persisted) return;
      document.querySelectorAll('form[data-submitting="true"]').forEach(function (form) {
        setBusy(form, false);
      });
    });

    return setBusy;
  }

  function initToasts() {
    var container = document.getElementById('toast-container');
    if (!container) return;

    var nextId = 0;
    var entries = [];
    var labels = {
      success: '✓',
      error: '✗',
      warning: '⚠',
      info: 'ℹ'
    };
    var durations = {
      success: readDuration(container.getAttribute('data-toast-duration'), 3),
      info: readDuration(container.getAttribute('data-toast-duration'), 3),
      warning: readDuration(container.getAttribute('data-toast-warning-duration'), 5),
      error: 0
    };

    function readDuration(value, fallback) {
      var number = Number(value);
      return Number.isFinite(number) && number >= 0 ? number : fallback;
    }

    function updateQueue() {
      entries.forEach(function (entry, index) {
        entry.element.hidden = index >= 5;
        if (index < 5) start(entry);
      });
    }

    function remove(entry) {
      if (entry.removing) return;
      entry.removing = true;
      window.clearTimeout(entry.timer);
      entry.element.classList.add('toast-removing');
      window.setTimeout(function () {
        entry.element.remove();
        entries = entries.filter(function (candidate) { return candidate !== entry; });
        updateQueue();
      }, 150);
    }

    function pause(entry) {
      if (!entry.timer || entry.paused || entry.removing) return;
      window.clearTimeout(entry.timer);
      entry.remaining = Math.max(0, entry.remaining - (Date.now() - entry.startedAt));
      entry.paused = true;
    }

    function resume(entry) {
      if (!entry.paused || entry.removing) return;
      entry.paused = false;
      entry.startedAt = Date.now();
      entry.timer = window.setTimeout(function () { remove(entry); }, entry.remaining);
    }

    function start(entry) {
      if (entry.element.hidden || entry.duration <= 0 || entry.timer || entry.removing) return;
      entry.remaining = entry.duration;
      entry.startedAt = Date.now();
      entry.timer = window.setTimeout(function () { remove(entry); }, entry.remaining);
    }

    function showToast(message, type) {
      type = Object.prototype.hasOwnProperty.call(labels, type) ? type : 'info';
      if (typeof message !== 'string' || message.trim() === '') return null;

      var element = document.createElement('div');
      element.className = 'toast toast-' + type;
      element.setAttribute('role', 'alert');
      element.setAttribute('aria-live', 'polite');

      var icon = document.createElement('span');
      icon.className = 'toast-icon';
      icon.setAttribute('aria-hidden', 'true');
      icon.textContent = labels[type];

      var text = document.createElement('span');
      text.className = 'toast-message';
      text.textContent = message;

      var close = document.createElement('button');
      close.type = 'button';
      close.className = 'toast-close btn btn-icon';
      close.setAttribute('aria-label', container.getAttribute('data-toast-dismiss-label') || 'Dismiss alert');
      close.textContent = '×';

      var progress = document.createElement('div');
      progress.className = 'toast-progress';
      progress.setAttribute('aria-hidden', 'true');
      if (durations[type] === 0) progress.hidden = true;

      element.appendChild(icon);
      element.appendChild(text);
      element.appendChild(close);
      element.appendChild(progress);

      var entry = {
        id: String(++nextId),
        element: element,
        duration: durations[type] * 1000,
        remaining: durations[type] * 1000,
        timer: 0,
        startedAt: 0,
        paused: false,
        removing: false
      };
      element.setAttribute('data-toast-id', entry.id);
      element.addEventListener('pointerenter', function () { pause(entry); });
      element.addEventListener('pointerleave', function () { resume(entry); });
      element.addEventListener('focusin', function () { pause(entry); });
      element.addEventListener('focusout', function (event) {
        if (!element.contains(event.relatedTarget)) resume(entry);
      });
      close.addEventListener('click', function () { remove(entry); });
      element.addEventListener('click', function (event) {
        if (event.target === element || event.target === text || event.target === icon) remove(entry);
      });

      entries.unshift(entry);
      container.insertBefore(element, container.firstChild);
      updateQueue();
      start(entry);
      return entry.id;
    }

    function dismissToast(id) {
      var entry = entries.find(function (candidate) { return candidate.id === String(id); });
      if (entry) remove(entry);
    }

    function dismissAllToasts() {
      entries.slice().forEach(remove);
    }

    document.addEventListener('keydown', function (event) {
      if (event.key !== 'Escape' || document.querySelector('dialog[open]')) return;
      var top = entries.find(function (entry) { return !entry.removing && !entry.element.hidden; });
      if (top) {
        event.preventDefault();
        remove(top);
      }
    });

    window.showToast = showToast;
    window.dismissToast = dismissToast;
    window.dismissAllToasts = dismissAllToasts;
  }

  function initNavigation() {
    function initialize(checkboxId, panelId, inlineNavigation) {
      var checkbox = document.getElementById(checkboxId);
      var panel = document.getElementById(panelId);
      if (!checkbox || !panel) return;

      function updateOverflow() {
        var collapsed = window.innerWidth >= 768 && inlineNavigation && inlineNavigation.scrollWidth > inlineNavigation.clientWidth;
        if (collapsed) {
          document.documentElement.setAttribute('data-nav-collapsed', '');
        } else {
          document.documentElement.removeAttribute('data-nav-collapsed');
        }
      }

      function focusableItems() {
        return Array.prototype.slice.call(panel.querySelectorAll('a[href], button:not([disabled]), input:not([disabled]), summary, [tabindex]:not([tabindex="-1"])'));
      }

      checkbox.addEventListener('change', function () {
        var items = focusableItems();
        if (checkbox.checked && items.length) items[0].focus();
        if (!checkbox.checked) checkbox.focus();
      });

      document.addEventListener('keydown', function (event) {
        if (!checkbox.checked) return;
        if (event.key === 'Escape') {
          checkbox.checked = false;
          checkbox.dispatchEvent(new Event('change'));
          return;
        }
        if (event.key !== 'Tab') return;
        var items = focusableItems();
        if (!items.length) {
          event.preventDefault();
          return;
        }
        var first = items[0];
        var last = items[items.length - 1];
        if (event.shiftKey && (document.activeElement === first || !panel.contains(document.activeElement))) {
          event.preventDefault();
          last.focus();
        } else if (!event.shiftKey && (document.activeElement === last || !panel.contains(document.activeElement))) {
          event.preventDefault();
          first.focus();
        }
      });

      if (inlineNavigation) {
        window.addEventListener('resize', updateOverflow, { passive: true });
        updateOverflow();
        if (document.fonts && document.fonts.ready) document.fonts.ready.then(updateOverflow);
      }
    }

    initialize('nav-toggle', 'nav-panel', document.getElementById('navigation'));
    initialize('admin-nav-toggle', 'admin-nav-panel', null);
  }

  var copyFeedbackTimers = new WeakMap();

  async function copyText(text, button) {
    var copied = false;
    try {
      if (navigator.clipboard && window.isSecureContext) {
        await navigator.clipboard.writeText(text);
        copied = true;
      } else {
        copied = copyWithSelection(text);
      }
    } catch (_) {
      copied = copyWithSelection(text);
    }
    announceCopyResult(button, copied);
  }

  function copyWithSelection(text) {
    var field = document.createElement('textarea');
    field.value = text;
    field.className = 'visually-hidden';
    field.setAttribute('readonly', '');
    document.body.appendChild(field);
    field.select();
    var copied = false;
    try {
      copied = document.execCommand('copy');
    } catch (_) {
      copied = false;
    }
    field.remove();
    return copied;
  }

  function announceCopyResult(button, copied) {
    var feedback = button.nextElementSibling;
    if (!feedback || !feedback.matches('[data-copy-feedback]')) {
      feedback = button.closest('.code-block, .section-card')?.querySelector('[data-copy-feedback]');
    }
    var copiedLabel = button.getAttribute('data-copied-label') || 'Copied!';
    if (!copied) {
      if (feedback) feedback.textContent = button.getAttribute('data-copy-failed') || '';
      return;
    }

    var icon = button.querySelector('.copy-icon');
    var label = button.querySelector('.copy-text');
    var originalIcon = icon ? icon.textContent : null;
    var originalLabel = label ? label.textContent : null;
    var originalText = !icon && !label ? button.textContent : null;
    var originalLive = label ? label.getAttribute('aria-live') : button.getAttribute('aria-live');
    var previousTimer = copyFeedbackTimers.get(button);
    if (previousTimer) window.clearTimeout(previousTimer);

    if (icon) icon.textContent = '✓';
    if (label) {
      label.setAttribute('aria-live', 'polite');
      label.textContent = copiedLabel;
    } else if (!icon) {
      button.setAttribute('aria-live', 'polite');
      button.textContent = '✓ ' + copiedLabel;
    }
    button.classList.add('is-copied');
    if (feedback) feedback.textContent = copiedLabel;

    var timer = window.setTimeout(function () {
      if (icon) icon.textContent = originalIcon;
      if (label) {
        label.textContent = originalLabel;
        if (originalLive === null) label.removeAttribute('aria-live');
        else label.setAttribute('aria-live', originalLive);
      } else if (!icon) {
        button.textContent = originalText;
        if (originalLive === null) button.removeAttribute('aria-live');
        else button.setAttribute('aria-live', originalLive);
      }
      button.classList.remove('is-copied');
      copyFeedbackTimers.delete(button);
    }, 2000);
    copyFeedbackTimers.set(button, timer);
  }

  function initAnnouncementDismissal(setBusy) {
    document.addEventListener('submit', function (event) {
      var form = event.target;
      if (!(form instanceof HTMLFormElement) || !form.matches('form.site-banner-dismiss')) return;
      if (!window.fetch || !window.FormData) return;
      event.preventDefault();
      fetch(form.action, {
        method: 'POST',
        body: new URLSearchParams(new FormData(form)),
        credentials: 'same-origin',
        redirect: 'follow'
      }).then(function (response) {
        if (!response.ok) throw new Error('dismissal failed');
        var banner = form.closest('.site-banner');
        if (banner) banner.remove();
      }).catch(function () {
        setBusy(form, false);
        form.submit();
      }).finally(function () {
        setBusy(form, false);
      });
    });
  }

  function initOfflineSupport() {
    if (!('serviceWorker' in navigator)) return;
    function isInstalledApp() {
      return window.matchMedia('(display-mode: standalone)').matches || window.navigator.standalone === true;
    }
    var workerRequired = document.querySelector('meta[name="service-worker"][content="required"]') !== null;
    var workerAllowed = isInstalledApp() || workerRequired;
    function removeServiceWorkers() {
      var registrations = navigator.serviceWorker.getRegistrations().then(function (items) {
        var appScope = new URL('/', window.location.href).href;
        return Promise.all(items.filter(function (registration) {
          return registration.scope === appScope;
        }).map(function (registration) { return registration.unregister(); }));
      });
      var appCaches = 'caches' in window ? caches.keys().then(function (names) {
        return Promise.all(names.filter(function (name) { return name.startsWith('cassocial-'); }).map(function (name) {
          return caches.delete(name);
        }));
      }) : Promise.resolve();
      return Promise.all([registrations, appCaches]).catch(function () {});
    }
    var variantMeta = document.querySelector('meta[name="offline-variant"]');
    var variant = variantMeta && variantMeta.content;
    var strings = {
      lang: document.documentElement.lang || 'en',
      dir: document.documentElement.dir || 'ltr',
      title: document.querySelector('meta[name="offline-title"]')?.content || 'Offline',
      heading: document.querySelector('meta[name="offline-heading"]')?.content || 'You are offline',
      message: document.querySelector('meta[name="offline-message"]')?.content || 'This page could not be loaded and no cached copy is available. Check your connection and try again.',
      unavailable_title: document.querySelector('meta[name="offline-unavailable-title"]')?.content || 'Site not responding',
      unavailable_heading: document.querySelector('meta[name="offline-unavailable-heading"]')?.content || 'The site did not respond',
      unavailable_message: document.querySelector('meta[name="offline-unavailable-message"]')?.content || 'The site did not respond. This page will try again automatically.',
      reload: document.querySelector('meta[name="offline-reload"]')?.content || 'Reload'
    };

    if (workerAllowed && 'caches' in window) {
      caches.open('cassocial-offline-strings').then(function (cache) {
        return cache.put('/offline-strings.json', new Response(JSON.stringify(strings), {
          headers: { 'Content-Type': 'application/json' }
        }));
      }).catch(function () {});
    }

    function postVariant(worker) {
      if (worker && variant && /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(variant)) {
        worker.postMessage({ type: 'OFFLINE_VARIANT', variant: variant });
      }
    }

    var updateAccepted = false;
    var reloading = false;
    function reloadOnce() {
      if (reloading) return;
      reloading = true;
      window.location.reload();
    }
    function activateWaitingWorker(registration) {
      updateAccepted = true;
      var waiting = registration.waiting;
      if (waiting) waiting.postMessage({ type: 'SKIP_WAITING' });
      window.setTimeout(reloadOnce, 5000);
    }
    function showUpdateNotification(registration) {
      var waiting = registration.waiting;
      var installed = window.matchMedia('(display-mode: standalone)').matches || window.navigator.standalone === true;
      if (!installed) {
        if (waiting) {
          activateWaitingWorker(registration);
        }
        return;
      }
      var dock = document.getElementById('banner-dock');
      if (!dock || dock.querySelector('[data-update-banner]')) return;
      var banner = document.createElement('div');
      banner.className = 'site-banner site-banner-info';
      banner.setAttribute('data-update-banner', '');
      banner.setAttribute('role', 'status');
      var label = document.createElement('span');
      label.className = 'site-banner-text';
      label.textContent = dock.dataset.updateAvailable || '';
      var updateButton = document.createElement('button');
      updateButton.type = 'button';
      updateButton.className = 'btn btn-primary btn-sm';
      updateButton.textContent = dock.dataset.updateNow || '';
      updateButton.addEventListener('click', function () {
        updateAccepted = true;
        navigator.serviceWorker.ready.then(function (readyRegistration) {
          if (readyRegistration.waiting) {
            activateWaitingWorker(readyRegistration);
          } else {
            reloadOnce();
          }
        }).catch(reloadOnce);
      });
      var laterButton = document.createElement('button');
      laterButton.type = 'button';
      laterButton.className = 'btn btn-secondary btn-sm';
      laterButton.textContent = dock.dataset.updateLater || '';
      laterButton.addEventListener('click', function () { banner.remove(); });
      banner.append(label, updateButton, laterButton);
      dock.appendChild(banner);
    }

    navigator.serviceWorker.addEventListener('controllerchange', function () {
      postVariant(navigator.serviceWorker.controller);
      if (updateAccepted) reloadOnce();
    });
    window.addEventListener('load', function () {
      if (!workerAllowed) {
        removeServiceWorkers();
        return;
      }
      navigator.serviceWorker.register('/sw.js', { scope: '/', updateViaCache: 'none' }).then(function (registration) {
        postVariant(navigator.serviceWorker.controller || registration.active);
        registration.addEventListener('updatefound', function () {
          var installing = registration.installing;
          if (!installing) return;
          installing.addEventListener('statechange', function () {
            if (installing.state === 'installed' && navigator.serviceWorker.controller) {
              showUpdateNotification(registration);
            }
          });
        });
        if (registration.waiting && navigator.serviceWorker.controller) {
          activateWaitingWorker(registration);
        }
        var checkForUpdate = function () { registration.update().catch(function () {}); };
        checkForUpdate();
        document.addEventListener('visibilitychange', function () {
          if (document.visibilityState === 'visible') checkForUpdate();
        });
        window.addEventListener('online', checkForUpdate);
        window.setInterval(function () {
          checkForUpdate();
        }, 60 * 60 * 1000);
      }).catch(function () {});
    }, { once: true });
  }

  function initInstallAction() {
    var button = document.querySelector('[data-install-action]');
    if (!button) return;
    var deferredPrompt = null;
    window.addEventListener('beforeinstallprompt', function (event) {
      event.preventDefault();
      deferredPrompt = event;
      button.hidden = false;
    });
    button.addEventListener('click', function () {
      if (!deferredPrompt) return;
      var promptEvent = deferredPrompt;
      deferredPrompt = null;
      button.hidden = true;
      promptEvent.prompt();
    });
    window.addEventListener('appinstalled', function () { button.hidden = true; });
  }

  function initBuildRecovery() {
    var renderedStamp = document.querySelector('meta[name="build-stamp"]')?.content || '';
    var recoveryKey = 'cassocial_recovered';
    var dirtyForms = new WeakSet();
    var reloadQueued = false;
    function wasRecovered() {
      try { return sessionStorage.getItem(recoveryKey) === '1'; } catch (error) { return false; }
    }
    function markRecovered() {
      try {
        sessionStorage.setItem(recoveryKey, '1');
        return true;
      } catch (error) {
        return false;
      }
    }
    function clearRecovered() {
      try { sessionStorage.removeItem(recoveryKey); } catch (error) {}
    }
    var recoveryTimer = window.setTimeout(function () {
      if (wasRecovered()) {
        showRecoveryError();
        return;
      }
      if (!markRecovered()) {
        showRecoveryError();
        return;
      }
      Promise.all([
        'serviceWorker' in navigator ? navigator.serviceWorker.getRegistrations().then(function (items) {
          return Promise.all(items.map(function (registration) { return registration.unregister(); }));
        }) : Promise.resolve(),
        'caches' in window ? caches.keys().then(function (keys) {
          return Promise.all(keys.map(function (key) { return caches.delete(key); }));
        }) : Promise.resolve()
      ]).catch(function () {}).then(function () { window.location.reload(); });
    }, 10000);

    function showRecoveryError() {
      var strings = {
        title: document.querySelector('meta[name="offline-title"]')?.content || 'Offline',
        heading: document.querySelector('meta[name="offline-heading"]')?.content || 'You are offline',
        message: document.querySelector('meta[name="offline-message"]')?.content || 'This page could not be loaded and no cached copy is available. Check your connection and try again.',
        unavailable_title: document.querySelector('meta[name="offline-unavailable-title"]')?.content || 'Site not responding',
        unavailable_heading: document.querySelector('meta[name="offline-unavailable-heading"]')?.content || 'The site did not respond',
        unavailable_message: document.querySelector('meta[name="offline-unavailable-message"]')?.content || 'The site did not respond. This page will try again automatically.',
        reload: document.querySelector('meta[name="offline-reload"]')?.content || 'Reload'
      };
      document.title = strings.title;
      var main = document.createElement('main');
      main.id = 'main-content';
      main.className = 'site-main';
      main.setAttribute('role', 'alert');
      var heading = document.createElement('h1');
      heading.textContent = strings.heading;
      var message = document.createElement('p');
      message.textContent = strings.message;
      var link = document.createElement('a');
      link.href = window.location.href;
      link.textContent = strings.reload;
      main.append(heading, message, link);
      document.body.replaceChildren(main);
    }

    function showReloadAction() {
      if (reloadQueued) return;
      reloadQueued = true;
      var dock = document.getElementById('banner-dock');
      if (!dock || dock.querySelector('[data-build-reload]')) return;
      var banner = document.createElement('div');
      banner.className = 'site-banner site-banner-info';
      banner.setAttribute('data-build-reload', '');
      banner.setAttribute('role', 'status');
      var label = document.createElement('span');
      label.className = 'site-banner-text';
      label.textContent = dock.dataset.updateAvailable || '';
      var button = document.createElement('button');
      button.type = 'button';
      button.className = 'btn btn-primary btn-sm';
      button.textContent = dock.dataset.updateNow || '';
      button.addEventListener('click', function () {
        if (!markRecovered()) {
          showRecoveryError();
          return;
        }
        window.location.reload();
      });
      banner.append(label, button);
      dock.appendChild(banner);
    }

    document.addEventListener('input', function (event) {
      if (event.target.form) dirtyForms.add(event.target.form);
    });
    document.addEventListener('change', function (event) {
      if (event.target.form) dirtyForms.add(event.target.form);
    });
    document.addEventListener('submit', function (event) {
      dirtyForms.delete(event.target);
    }, true);

    if (window.fetch) {
      var originalFetch = window.fetch.bind(window);
      window.fetch = function (input, init) {
        if (!window.AbortController) return originalFetch(input, init);
        var controller = new AbortController();
        var options = Object.assign({}, init || {}, { signal: controller.signal });
        var sourceSignal = init && init.signal || input && input.signal;
        var abortSource = function () { controller.abort(); };
        if (sourceSignal) {
          if (sourceSignal.aborted) controller.abort();
          else sourceSignal.addEventListener('abort', abortSource, { once: true });
        }
        var timer = window.setTimeout(function () { controller.abort(); }, 30000);
        return originalFetch(input, options).then(function (response) {
          var currentStamp = response.headers.get('X-Build');
          if (renderedStamp && currentStamp && currentStamp !== renderedStamp) {
            window.setTimeout(function () {
              if (Array.from(document.forms).some(function (form) { return dirtyForms.has(form); })) showReloadAction();
              else if (!wasRecovered()) {
                if (markRecovered()) window.location.reload();
                else showRecoveryError();
              }
            }, 0);
          }
          return response;
        }).finally(function () {
          window.clearTimeout(timer);
          if (sourceSignal) sourceSignal.removeEventListener('abort', abortSource);
        });
      };
    }

    var finishFirstRender = function () {
      window.clearTimeout(recoveryTimer);
      clearRecovered();
    };
    if (document.readyState === 'complete') window.requestAnimationFrame(finishFirstRender);
    else window.addEventListener('load', function () { window.requestAnimationFrame(finishFirstRender); }, { once: true });
  }

  function init() {
    var setBusy = initSubmitState();
    initBuildRecovery();
    initNavigation();
    initThemePreview();
    initAlertDismissal();
    initClipboard();
    initCookiePreferences();
    initComponentStatePreviews();
    initToasts();
    initAnnouncementDismissal(setBusy);
    initOfflineSupport();
    initInstallAction();
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init, { once: true });
  } else {
    init();
  }
})();
