import Foundation

struct GatewayHTTPError: LocalizedError {
    let statusCode: Int
    let message: String
    /// Stable code from the session server, when it sends one.
    var code: String? = nil

    var errorDescription: String? {
        guard let code else { return message }
        let text = ServerErrorCode(rawValue: code)?.message ?? message
        // The technical details mode (on by default) also shows the code.
        let showsCode = UserDefaults.standard.object(forKey: VarcoPreferences.technicalDetails) as? Bool ?? true
        return showsCode ? "\(text) (\(code))" : text
    }
}

struct GatewayResponse {
    let data: Data
    let headers: [String: String]
}

struct Gateway {
    let baseURL: URL
    let token: String

    init(address: String, token: String) throws {
        guard let url = URL(string: address.trimmingCharacters(in: .whitespacesAndNewlines)),
              let scheme = url.scheme?.lowercased(), let host = url.host,
              url.user == nil, url.password == nil, url.query == nil, url.fragment == nil,
              url.path.isEmpty || url.path == "/",
              scheme == "https" || (scheme == "http" && ["localhost", "127.0.0.1", "::1"].contains(host)) else {
            throw ClientFailure.invalidServerURL
        }
        guard !token.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
              !token.contains("\r"), !token.contains("\n") else {
            throw ClientFailure.transport("Inserisci il token del server per collegarti.")
        }
        baseURL = url
        self.token = token
    }

    func status() async throws -> Data {
        try await request(path: "stato", maximum: 4_194_304).data
    }

    /// `progress` receives bytes sent and the file size while the key streams from disk.
    func uploadEvaluationKey(from file: URL,
                             progress: (@Sendable (Int64, Int64) -> Void)? = nil) async throws {
        _ = try await request(path: "chiave", method: "POST", upload: file, maximum: 65_536, progress: progress)
    }

    func evaluate(_ ciphertext: Data) async throws -> GatewayResponse {
        try await request(path: "varco", method: "POST", body: ciphertext, maximum: 65_536)
    }

    private func request(path: String, method: String = "GET", body: Data? = nil,
                         upload: URL? = nil, maximum: Int,
                         progress: (@Sendable (Int64, Int64) -> Void)? = nil) async throws -> GatewayResponse {
        var request = URLRequest(url: baseURL.appendingPathComponent(path))
        request.httpMethod = method
        request.timeoutInterval = method == "GET" ? 30 : 300
        request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        request.setValue("application/octet-stream", forHTTPHeaderField: "Content-Type")
        request.setValue("no-store", forHTTPHeaderField: "Cache-Control")
        request.httpBody = body
        if let upload {
            let size = try upload.resourceValues(forKeys: [.fileSizeKey]).fileSize
            guard let size else { throw ClientFailure.unsupportedKeySize }
            request.setValue(String(size), forHTTPHeaderField: "Content-Length")
        } else if let body {
            request.setValue(String(body.count), forHTTPHeaderField: "Content-Length")
        }
        return try await BoundedTransfer.run(request, upload: upload, maximum: maximum, progress: progress)
    }
}

/// A bounded data delegate prevents a remote response from allocating unbounded memory.
/// Key uploads stream from disk; plaintext keys and camera images never enter this transport.
final class BoundedTransfer: NSObject, URLSessionDataDelegate, @unchecked Sendable {
    private let maximum: Int
    private var buffer = Data()
    private var response: HTTPURLResponse?
    private var continuation: CheckedContinuation<GatewayResponse, Error>?
    private var session: URLSession?
    private let progress: (@Sendable (Int64, Int64) -> Void)?

    private init(maximum: Int, continuation: CheckedContinuation<GatewayResponse, Error>,
                 progress: (@Sendable (Int64, Int64) -> Void)?) {
        self.maximum = maximum
        self.continuation = continuation
        self.progress = progress
    }

    static func run(_ request: URLRequest, upload: URL?, maximum: Int,
                    progress: (@Sendable (Int64, Int64) -> Void)? = nil) async throws -> GatewayResponse {
        try Task.checkCancellation()
        let cancellation = TransferCancellation()
        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                let transfer = BoundedTransfer(maximum: maximum, continuation: continuation, progress: progress)
                let config = URLSessionConfiguration.ephemeral
                config.urlCache = nil
                config.httpCookieStorage = nil
                config.httpShouldSetCookies = false
                // The whole transfer. A key upload (~307 MB) gets the server's 30 minutes for the body,
                // so a slow connection finishes instead of failing; `timeoutInterval` still ends one
                // that stops moving.
                config.timeoutIntervalForResource = upload == nil ? 330 : 1860
                let session = URLSession(configuration: config, delegate: transfer, delegateQueue: nil)
                transfer.session = session
                let task: URLSessionTask
                if let upload { task = session.uploadTask(with: request, fromFile: upload) }
                else { task = session.dataTask(with: request) }
                cancellation.install(task)
                task.resume()
            }
        } onCancel: { cancellation.cancel() }
    }

    func urlSession(_ session: URLSession, task: URLSessionTask,
                    willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest,
                    completionHandler: @escaping (URLRequest?) -> Void) {
        completionHandler(nil)
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, didSendBodyData bytesSent: Int64,
                    totalBytesSent: Int64, totalBytesExpectedToSend: Int64) {
        progress?(totalBytesSent, totalBytesExpectedToSend)
    }

    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask,
                    didReceive response: URLResponse,
                    completionHandler: @escaping (URLSession.ResponseDisposition) -> Void) {
        guard let http = response as? HTTPURLResponse,
              response.expectedContentLength <= Int64(maximum) else {
            finish(.failure(ClientFailure.invalidResponse))
            completionHandler(.cancel)
            return
        }
        self.response = http
        completionHandler(.allow)
    }

    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive data: Data) {
        guard buffer.count <= maximum - data.count else {
            finish(.failure(ClientFailure.invalidResponse))
            dataTask.cancel()
            return
        }
        buffer.append(data)
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
        if let error { finish(.failure(error)); return }
        guard let response else { finish(.failure(ClientFailure.invalidResponse)); return }
        guard (200...299).contains(response.statusCode) else {
            let message: String
            switch response.statusCode {
            case 401, 403: message = "Il server non ha accettato la credenziale del dispositivo."
            case 409: message = "Il server usa una chiave diversa o la galleria è cambiata. Controlla la configurazione e riprova."
            case 429, 503: message = "Il server è occupato. Attendi un momento e riprova."
            default: message = "Il server ha risposto con un errore (\(response.statusCode))."
            }
            let body = try? JSONSerialization.jsonObject(with: buffer) as? [String: Any]
            let serverMessage = body?["errore"] as? String
            let code = (body?["code"] as? String).flatMap { $0.count <= 64 ? $0 : nil }
            finish(.failure(GatewayHTTPError(statusCode: response.statusCode,
                message: serverMessage.map { String($0.prefix(400)) } ?? message, code: code)))
            return
        }
        var headers: [String: String] = [:]
        for (key, value) in response.allHeaderFields {
            headers[String(describing: key).lowercased()] = String(describing: value)
        }
        finish(.success(GatewayResponse(data: buffer, headers: headers)))
    }

    private func finish(_ result: Result<GatewayResponse, Error>) {
        guard let continuation else { return }
        self.continuation = nil
        continuation.resume(with: result)
        session?.finishTasksAndInvalidate()
        session = nil
    }
}

private final class TransferCancellation: @unchecked Sendable {
    private let lock = NSLock()
    private var task: URLSessionTask?
    private var cancelled = false

    func install(_ task: URLSessionTask) {
        lock.lock()
        self.task = task
        let shouldCancel = cancelled
        lock.unlock()
        if shouldCancel { task.cancel() }
    }

    func cancel() {
        lock.lock()
        cancelled = true
        let active = task
        lock.unlock()
        active?.cancel()
    }
}
