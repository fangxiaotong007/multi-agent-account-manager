import Foundation
import WebKit

// iOS 16 has no per-WebView proxy API (WKWebsiteDataStore.proxyConfigurations
// is iOS 17+). This bridge intercepts same-origin /api/ fetch calls in JS,
// replays them natively through the account's local HTTP proxy bridge
// (spec.proxyUrl, normally http://127.0.0.1:<port> from the Rust proxy
// bridge), and streams the response back into a JS ReadableStream.
// Page loads, static assets and multipart uploads stay on the WebView's
// normal (system proxy) path.
final class JsProxyBridge: NSObject, URLSessionDataDelegate {
  static let handlerName = "maamProxyBridge"

  private let proxyHost: String
  private let proxyPort: Int
  private let proxyUser: String?
  private let proxyPassword: String?
  private let allowedHosts: [String]
  private let accountUuid: String
  private let userAgent: String

  weak var webView: WKWebView?

  private var session: URLSession!
  private let lock = NSLock()
  private var tasks: [String: URLSessionDataTask] = [:]
  private var taskIds: [Int: String] = [:]
  private var headersSent: Set<String> = []

  init?(proxyRaw: String, allowedHosts: [String], accountUuid: String, userAgent: String) {
    let trimmed = proxyRaw.trimmingCharacters(in: .whitespacesAndNewlines)
    guard let url = URL(string: trimmed),
          url.scheme?.lowercased() == "http",
          let host = url.host, !host.isEmpty else {
      return nil
    }
    self.proxyHost = host
    self.proxyPort = url.port ?? 80
    self.proxyUser = url.user
    self.proxyPassword = url.password
    self.allowedHosts = allowedHosts
    self.accountUuid = accountUuid
    self.userAgent = userAgent
    super.init()

    let config = URLSessionConfiguration.ephemeral
    config.connectionProxyDictionary = [
      "HTTPEnable": 1,
      "HTTPProxy": proxyHost,
      "HTTPPort": proxyPort,
      "HTTPSEnable": 1,
      "HTTPSProxy": proxyHost,
      "HTTPSPort": proxyPort,
    ]
    config.httpCookieStorage = nil
    config.httpShouldSetCookies = false
    config.timeoutIntervalForRequest = 180
    config.timeoutIntervalForResource = 900
    config.waitsForConnectivity = false
    session = URLSession(configuration: config, delegate: self, delegateQueue: nil)
  }

  func cancelAll() {
    lock.lock()
    let pending = Array(tasks.values)
    tasks.removeAll()
    taskIds.removeAll()
    headersSent.removeAll()
    lock.unlock()
    for task in pending {
      task.cancel()
    }
  }

  // MARK: - JS -> native

  func handle(body: Any, webView messageWebView: WKWebView?) {
    guard let dict = body as? [String: Any],
          let action = dict["action"] as? String,
          let id = dict["id"] as? String, !id.isEmpty else {
      return
    }
    if action == "abort" {
      lock.lock()
      let task = tasks.removeValue(forKey: id)
      if let task = task {
        taskIds.removeValue(forKey: task.taskIdentifier)
      }
      headersSent.remove(id)
      lock.unlock()
      task?.cancel()
      return
    }
    guard action == "request",
          let urlRaw = dict["url"] as? String,
          let url = URL(string: urlRaw),
          url.scheme?.lowercased() == "https",
          AccountSessionCoordinator.shared.hostMatchesAllowed(url, allowedHosts: allowedHosts) else {
      if action == "request" {
        send(["id": id, "kind": "error", "message": "proxy bridge: url not allowed"])
      }
      return
    }
    let method = ((dict["method"] as? String) ?? "GET").uppercased()
    let bodyText = dict["body"] as? String
    let credentials = (dict["credentials"] as? String) ?? "same-origin"
    let pageUrl = dict["pageUrl"] as? String
    let language = dict["language"] as? String
    var headerPairs: [(String, String)] = []
    if let rawHeaders = dict["headers"] as? [Any] {
      for item in rawHeaders {
        guard let pair = item as? [Any], pair.count >= 2,
              let name = pair[0] as? String, let value = pair[1] as? String else {
          continue
        }
        headerPairs.append((name, value))
      }
    }

    let cookieStore = (messageWebView ?? webView)?.configuration.websiteDataStore.httpCookieStore
    let start: ([HTTPCookie]) -> Void = { [weak self] cookies in
      guard let self = self else { return }
      var request = URLRequest(url: url)
      request.httpMethod = method
      request.cachePolicy = .reloadIgnoringLocalCacheData
      let dropped: Set<String> = [
        "host", "cookie", "content-length", "connection", "accept-encoding",
        "origin", "referer", "user-agent",
      ]
      for (name, value) in headerPairs where !dropped.contains(name.lowercased()) {
        request.setValue(value, forHTTPHeaderField: name)
      }
      request.setValue(self.userAgent, forHTTPHeaderField: "User-Agent")
      if let host = url.host {
        request.setValue("https://\(host)", forHTTPHeaderField: "Origin")
      }
      if let pageUrl = pageUrl, !pageUrl.isEmpty {
        request.setValue(pageUrl, forHTTPHeaderField: "Referer")
      }
      if let language = language, !language.isEmpty,
         request.value(forHTTPHeaderField: "Accept-Language") == nil {
        request.setValue(language, forHTTPHeaderField: "Accept-Language")
      }
      if credentials != "omit" {
        let cookieHeader = Self.cookieHeader(cookies: cookies, for: url)
        if !cookieHeader.isEmpty {
          request.setValue(cookieHeader, forHTTPHeaderField: "Cookie")
        }
      }
      if let bodyText = bodyText, method != "GET", method != "HEAD" {
        request.httpBody = Data(bodyText.utf8)
      }
      let task = self.session.dataTask(with: request)
      self.lock.lock()
      self.tasks[id] = task
      self.taskIds[task.taskIdentifier] = id
      self.lock.unlock()
      task.resume()
    }

    if credentials == "omit" || cookieStore == nil {
      start([])
    } else {
      cookieStore?.getAllCookies { cookies in
        start(cookies)
      }
    }
  }

  private static func cookieHeader(cookies: [HTTPCookie], for url: URL) -> String {
    guard let host = url.host?.lowercased() else { return "" }
    let path = url.path.isEmpty ? "/" : url.path
    let now = Date()
    let matched = cookies.filter { cookie in
      if let expires = cookie.expiresDate, expires <= now { return false }
      if cookie.isSecure && url.scheme?.lowercased() != "https" { return false }
      let domain = cookie.domain.lowercased().trimmingCharacters(in: CharacterSet(charactersIn: "."))
      guard host == domain || host.hasSuffix("." + domain) else { return false }
      let cookiePath = cookie.path.isEmpty ? "/" : cookie.path
      return path == cookiePath || path.hasPrefix(cookiePath.hasSuffix("/") ? cookiePath : cookiePath + "/")
    }
    // Longer paths first, matching browser cookie ordering.
    let sorted = matched.sorted { $0.path.count > $1.path.count }
    return sorted.map { "\($0.name)=\($0.value)" }.joined(separator: "; ")
  }

  // MARK: - native -> JS

  private func send(_ payload: [String: Any]) {
    guard let data = try? JSONSerialization.data(withJSONObject: payload),
          var json = String(data: data, encoding: .utf8) else {
      return
    }
    json = json
      .replacingOccurrences(of: "\u{2028}", with: "\\u2028")
      .replacingOccurrences(of: "\u{2029}", with: "\\u2029")
    let js = "window.__maamProxyBridgeReceive && window.__maamProxyBridgeReceive(\(json));"
    DispatchQueue.main.async { [weak self] in
      self?.webView?.evaluateJavaScript(js, completionHandler: nil)
    }
  }

  private func id(for task: URLSessionTask) -> String? {
    lock.lock()
    defer { lock.unlock() }
    return taskIds[task.taskIdentifier]
  }

  private func storeResponseCookies(_ response: HTTPURLResponse, url: URL) {
    var fields: [String: String] = [:]
    for (key, value) in response.allHeaderFields {
      if let k = key as? String, let v = value as? String {
        fields[k] = v
      }
    }
    let cookies = HTTPCookie.cookies(withResponseHeaderFields: fields, for: url)
    guard !cookies.isEmpty else { return }
    LegacyCookieVault.shared.saveCookies(uuid: accountUuid, cookies: cookies)
    DispatchQueue.main.async { [weak self] in
      guard let store = self?.webView?.configuration.websiteDataStore.httpCookieStore else { return }
      for cookie in cookies {
        store.setCookie(cookie, completionHandler: nil)
      }
    }
  }

  // MARK: - URLSessionDataDelegate

  func urlSession(
    _ session: URLSession,
    dataTask: URLSessionDataTask,
    didReceive response: URLResponse,
    completionHandler: @escaping (URLSession.ResponseDisposition) -> Void
  ) {
    guard let id = id(for: dataTask), let http = response as? HTTPURLResponse else {
      completionHandler(.allow)
      return
    }
    if let url = http.url {
      storeResponseCookies(http, url: url)
    }
    var headerPairs: [[String]] = []
    for (key, value) in http.allHeaderFields {
      guard let name = key as? String, let val = value as? String else { continue }
      let lower = name.lowercased()
      // URLSession already decompressed the body and cookies are written
      // back natively; forwarding these would corrupt the JS Response.
      if lower == "set-cookie" || lower == "content-encoding" || lower == "content-length" {
        continue
      }
      headerPairs.append([name, val])
    }
    lock.lock()
    headersSent.insert(id)
    lock.unlock()
    send([
      "id": id,
      "kind": "headers",
      "status": http.statusCode,
      "statusText": HTTPURLResponse.localizedString(forStatusCode: http.statusCode),
      "headers": headerPairs,
      "url": http.url?.absoluteString ?? "",
    ])
    completionHandler(.allow)
  }

  func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive data: Data) {
    guard let id = id(for: dataTask), !data.isEmpty else { return }
    send(["id": id, "kind": "chunk", "data": data.base64EncodedString()])
  }

  func urlSession(
    _ session: URLSession,
    task: URLSessionTask,
    willPerformHTTPRedirection response: HTTPURLResponse,
    newRequest request: URLRequest,
    completionHandler: @escaping (URLRequest?) -> Void
  ) {
    if let url = response.url {
      storeResponseCookies(response, url: url)
    }
    guard let newUrl = request.url,
          AccountSessionCoordinator.shared.hostMatchesAllowed(newUrl, allowedHosts: allowedHosts) else {
      completionHandler(nil)
      return
    }
    var next = request
    let finish: ([HTTPCookie]) -> Void = { cookies in
      let header = Self.cookieHeader(cookies: cookies, for: newUrl)
      next.setValue(header.isEmpty ? nil : header, forHTTPHeaderField: "Cookie")
      completionHandler(next)
    }
    DispatchQueue.main.async { [weak self] in
      if let store = self?.webView?.configuration.websiteDataStore.httpCookieStore {
        store.getAllCookies { cookies in finish(cookies) }
      } else {
        finish([])
      }
    }
  }

  func urlSession(
    _ session: URLSession,
    task: URLSessionTask,
    didReceive challenge: URLAuthenticationChallenge,
    completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void
  ) {
    if challenge.protectionSpace.authenticationMethod == "NSURLAuthenticationMethodHTTPProxy",
       let user = proxyUser, !user.isEmpty {
      let credential = URLCredential(user: user, password: proxyPassword ?? "", persistence: .forSession)
      completionHandler(.useCredential, credential)
      return
    }
    completionHandler(.performDefaultHandling, nil)
  }

  func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
    lock.lock()
    let id = taskIds.removeValue(forKey: task.taskIdentifier)
    if let id = id {
      tasks.removeValue(forKey: id)
      headersSent.remove(id)
    }
    lock.unlock()
    guard let id = id else { return }
    if let error = error as NSError? {
      if error.domain == NSURLErrorDomain && error.code == NSURLErrorCancelled {
        send(["id": id, "kind": "error", "message": "AbortError", "aborted": true])
      } else {
        send(["id": id, "kind": "error", "message": error.localizedDescription])
      }
    } else {
      send(["id": id, "kind": "end"])
    }
  }

  // MARK: - Injected JS

  static let script = #"""
(() => {
  try {
    if (window.__maamProxyBridgeInstalled) return;
    const handler = window.webkit && window.webkit.messageHandlers && window.webkit.messageHandlers.maamProxyBridge;
    if (!handler || typeof window.fetch !== 'function') return;
    window.__maamProxyBridgeInstalled = true;
    const origFetch = window.fetch.bind(window);
    const pending = new Map();
    let seq = 0;

    const b64ToBytes = (b64) => {
      const bin = atob(b64);
      const bytes = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
      return bytes;
    };

    window.__maamProxyBridgeReceive = (msg) => {
      const entry = pending.get(msg.id);
      if (!entry) return;
      if (msg.kind === 'headers') {
        entry.headersReceived = true;
        if (entry.timer) { clearTimeout(entry.timer); entry.timer = null; }
        try {
          const headers = new Headers();
          (msg.headers || []).forEach((pair) => { try { headers.append(pair[0], pair[1]); } catch (_) {} });
          const noBody = msg.status === 204 || msg.status === 205 || msg.status === 304;
          const res = new Response(noBody ? null : entry.stream, {
            status: msg.status,
            statusText: msg.statusText || '',
            headers
          });
          try { Object.defineProperty(res, 'url', { value: msg.url || entry.url }); } catch (_) {}
          entry.resolve(res);
        } catch (e) {
          entry.fail(e);
        }
      } else if (msg.kind === 'chunk') {
        if (entry.controller) {
          try { entry.controller.enqueue(b64ToBytes(msg.data || '')); } catch (_) {}
        }
      } else if (msg.kind === 'end') {
        pending.delete(msg.id);
        if (entry.controller) { try { entry.controller.close(); } catch (_) {} }
        if (!entry.headersReceived) entry.fail(new TypeError('proxy bridge: empty response'));
      } else if (msg.kind === 'error') {
        pending.delete(msg.id);
        const err = msg.aborted
          ? new DOMException('The user aborted a request.', 'AbortError')
          : new TypeError('proxy bridge: ' + (msg.message || 'request failed'));
        if (entry.headersReceived && entry.controller) {
          try { entry.controller.error(err); } catch (_) {}
        } else {
          entry.fail(err);
        }
      }
    };

    const isBinaryBody = (body) => {
      if (!body) return false;
      try {
        if (typeof FormData !== 'undefined' && body instanceof FormData) return true;
        if (typeof Blob !== 'undefined' && body instanceof Blob) return true;
        if (body instanceof ArrayBuffer || ArrayBuffer.isView(body)) return true;
        if (typeof ReadableStream !== 'undefined' && body instanceof ReadableStream) return true;
      } catch (_) {}
      return false;
    };

    window.fetch = async function (input, init) {
      let urlStr = '';
      let method = 'GET';
      let credentials = 'same-origin';
      let signal = null;
      const headers = new Headers();
      try {
        if (typeof input === 'string' || input instanceof URL) {
          urlStr = String(input);
        } else if (input && typeof input === 'object') {
          urlStr = input.url || '';
          method = input.method || 'GET';
          credentials = input.credentials || credentials;
          signal = input.signal || null;
          if (input.headers) new Headers(input.headers).forEach((v, k) => headers.set(k, v));
        }
        if (init) {
          if (init.method) method = init.method;
          if (init.credentials) credentials = init.credentials;
          if (init.signal) signal = init.signal;
          if (init.headers) new Headers(init.headers).forEach((v, k) => headers.set(k, v));
        }
        method = String(method || 'GET').toUpperCase();
        const parsed = new URL(urlStr, location.href);
        const contentType = (headers.get('content-type') || '').toLowerCase();
        const body = init ? init.body : undefined;
        const bridgeable =
          parsed.origin === location.origin &&
          parsed.pathname.startsWith('/api/') &&
          credentials !== 'omit' &&
          !contentType.includes('multipart/form-data') &&
          !isBinaryBody(body);
        if (!bridgeable) return origFetch(input, init);

        let bodyText = null;
        if (typeof body === 'string') bodyText = body;
        else if (body instanceof URLSearchParams) bodyText = body.toString();
        else if (body != null) return origFetch(input, init);
        else if (input && typeof input === 'object' && method !== 'GET' && method !== 'HEAD' && typeof input.clone === 'function') {
          bodyText = await input.clone().text();
        }
        if (bodyText && bodyText.length > 4194304) return origFetch(input, init);
        if (signal && signal.aborted) throw new DOMException('The user aborted a request.', 'AbortError');

        const id = 'pb_' + Date.now() + '_' + (++seq);
        const headerPairs = [];
        headers.forEach((v, k) => headerPairs.push([k, v]));

        const responsePromise = new Promise((resolve, reject) => {
          const entry = {
            url: parsed.href,
            headersReceived: false,
            controller: null,
            stream: null,
            timer: null,
            resolve,
            fail: reject
          };
          entry.stream = new ReadableStream({
            start(controller) { entry.controller = controller; },
            cancel() {
              pending.delete(id);
              try { handler.postMessage({ action: 'abort', id }); } catch (_) {}
            }
          });
          entry.timer = setTimeout(() => {
            if (!entry.headersReceived) {
              pending.delete(id);
              try { handler.postMessage({ action: 'abort', id }); } catch (_) {}
              reject(new TypeError('proxy bridge: timeout'));
            }
          }, 90000);
          pending.set(id, entry);
          if (signal && typeof signal.addEventListener === 'function') {
            signal.addEventListener('abort', () => {
              try { handler.postMessage({ action: 'abort', id }); } catch (_) {}
            }, { once: true });
          }
          handler.postMessage({
            action: 'request',
            id,
            url: parsed.href,
            method,
            headers: headerPairs,
            body: bodyText,
            credentials,
            pageUrl: location.href,
            language: navigator.language || ''
          });
        });

        try {
          return await responsePromise;
        } catch (err) {
          // Only idempotent reads fall back to the WebView's own route
          // (system proxy). Retrying a POST could double-send a chat turn.
          if ((method === 'GET' || method === 'HEAD') && !(err && err.name === 'AbortError')) {
            return origFetch(input, init);
          }
          throw err;
        }
      } catch (err) {
        if (err && (err.name === 'AbortError' || String(err.message || '').startsWith('proxy bridge'))) throw err;
        return origFetch(input, init);
      }
    };
  } catch (_) {}
})();
"""#
}
