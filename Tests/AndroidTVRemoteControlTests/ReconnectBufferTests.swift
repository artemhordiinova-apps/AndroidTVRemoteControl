import Network
import XCTest
@testable import AndroidTVRemoteControl

final class ReconnectBufferTests: XCTestCase {
    private var tv: FakeTV!
    private var remote: RemoteManager!
    private var log: StateLog!

    override func setUpWithError() throws {
        tv = try FakeTV()
        try tv.start()
        let log = StateLog()
        self.log = log
        remote = RemoteManager(PlainTLSManager { .Result(nil) },
                               CommandNetwork.DeviceInfo("phone", "iPhone device", "1.0.0", "Nova TV Remote", "1.0.8"))
        remote.stateChanged = { log.record($0) }
        remote.receiveData = { data, _ in log.recordReceived(data) }
    }

    override func tearDown() {
        remote.disconnect()
        tv.stop()
    }

    func testFixtureBytesAreWhatTheLibraryExpects() {
        XCTAssertNotNil(CommandNetwork.AndroidTVConfigurationMessage(Data(TVBytes.configure)))
        XCTAssertNil(CommandNetwork.Ping.extract(from: TVBytes.configure + TVBytes.power + TVBytes.currentApp + TVBytes.volume))
        XCTAssertNil(VolumeLevel(TVBytes.currentApp))
        XCTAssertNil(VolumeLevel(TVBytes.poweredOff))
        XCTAssertNotNil(VolumeLevel(TVBytes.volume))
    }

    func testReconnectPairsAgainWhenNothingWasLeftUnread() async {
        await connectAndPair()

        reconnect()

        let pairedAgain = await waitUntil(3) { self.log.pairedCount == 2 }
        XCTAssertTrue(pairedAgain, "states after reconnect: \(log.states)")
        XCTAssertEqual(tv.handshakeMessages(onConnection: 1), 2)
    }

    func testReconnectPairsAgainAfterTheTVReportedAnAppChange() async {
        await assertReconnectPairs(afterTheTVSent: TVBytes.currentApp)
    }

    func testReconnectPairsAgainAfterTheTVReportedPowerOff() async {
        await assertReconnectPairs(afterTheTVSent: TVBytes.poweredOff)
    }

    private func assertReconnectPairs(afterTheTVSent message: [UInt8], file: StaticString = #filePath, line: UInt = #line) async {
        await connectAndPair()
        let before = log.bytesReceived
        tv.sendOnLatest(message)
        let delivered = await waitUntil(2) { self.log.bytesReceived >= before + message.count }
        XCTAssertTrue(delivered, file: file, line: line)

        reconnect()

        let pairedAgain = await waitUntil(3) { self.log.pairedCount == 2 }
        XCTAssertTrue(pairedAgain, "handshake stalled, states after reconnect: \(log.states)", file: file, line: line)
        XCTAssertEqual(tv.handshakeMessages(onConnection: 1), 2, file: file, line: line)
    }

    private func connectAndPair() async {
        remote.connect("127.0.0.1", port: tv.port)
        let paired = await waitUntil(3) { self.log.pairedCount == 1 }
        XCTAssertTrue(paired, "first connection never paired: \(log.states)")
    }

    private func reconnect() {
        log.clearStates()
        remote.disconnect()
        remote.connect("127.0.0.1", port: tv.port)
    }

    private func waitUntil(_ seconds: TimeInterval, _ condition: @escaping () -> Bool) async -> Bool {
        let deadline = Date().addingTimeInterval(seconds)
        while Date() < deadline {
            if condition() { return true }
            try? await Task.sleep(nanoseconds: 20_000_000)
        }
        return condition()
    }
}

private final class PlainTLSManager: TLSManager {
    override func getNWParams(_ queue: DispatchQueue, timeout: Int = 60) -> AndroidTVRemoteControl.Result<NWParameters> {
        .Result(NWParameters.tcp)
    }
}

private enum TVBytes {
    static let firstConfigurationAccepted: [UInt8] = [0x02, 0x12, 0x00]
    static let power: [UInt8] = [5, 194, 2, 2, 8, 1]
    static let poweredOff: [UInt8] = [5, 194, 2, 2, 8, 0]
    static let currentApp: [UInt8] = [16, 162, 1, 13, 10, 11, 98, 9, 99, 111, 109, 46, 118, 107, 46, 116, 118]
    static let volume: [UInt8] = [27, 146, 3, 24, 8, 2, 16, 2, 26, 8, 65, 105, 80, 108, 117, 115, 50, 75, 32, 2, 40, 0, 48, 100, 56, 74, 64, 0]

    static var configure: [UInt8] {
        var info = string("TV")
        info += [0x12] + string("Acme")
        info += [0x18, 0x01, 0x22] + string("1")
        info += [0x2a] + string("atvremote")
        info += [0x32] + string("1")
        let body: [UInt8] = [0x0a, UInt8(info.count + 6), 0x08, 0xEE, 0x04, 0x12, UInt8(info.count + 1), 0x0a] + info
        return [UInt8(body.count)] + body
    }

    private static func string(_ value: String) -> [UInt8] {
        [UInt8(value.utf8.count)] + Array(value.utf8)
    }
}

private enum FakeTVError: Error {
    case listenerNotReady
}

private final class FakeTV {
    private enum HandshakeMessage {
        case firstConfiguration
        case secondConfiguration
    }

    private let listener: NWListener
    private let queue = DispatchQueue(label: "fake.tv")
    private let lock = NSLock()
    private var connections: [NWConnection] = []
    private var handshakeCounts: [Int] = []
    private var inboxes: [[UInt8]] = []

    init() throws {
        listener = try NWListener(using: .tcp, on: .any)
    }

    var port: UInt16 { listener.port?.rawValue ?? 0 }

    func handshakeMessages(onConnection index: Int) -> Int {
        lock.lock()
        defer { lock.unlock() }
        return handshakeCounts.indices.contains(index) ? handshakeCounts[index] : 0
    }

    func start() throws {
        let ready = DispatchSemaphore(value: 0)
        listener.stateUpdateHandler = { state in
            if case .ready = state { ready.signal() }
        }
        listener.newConnectionHandler = { [weak self] connection in self?.accept(connection) }
        listener.start(queue: queue)
        guard ready.wait(timeout: .now() + 5) == .success else { throw FakeTVError.listenerNotReady }
    }

    func stop() {
        listener.cancel()
        lock.lock()
        let open = connections
        lock.unlock()
        open.forEach { $0.cancel() }
    }

    func sendOnLatest(_ bytes: [UInt8]) {
        lock.lock()
        let latest = connections.last
        lock.unlock()
        latest?.send(content: Data(bytes), completion: .contentProcessed { _ in })
    }

    private func accept(_ connection: NWConnection) {
        lock.lock()
        connections.append(connection)
        handshakeCounts.append(0)
        inboxes.append([])
        let index = connections.count - 1
        lock.unlock()
        connection.stateUpdateHandler = { [weak self] state in
            guard case .ready = state else { return }
            connection.send(content: Data(TVBytes.configure), completion: .contentProcessed { _ in })
            self?.receive(on: connection, index: index)
        }
        connection.start(queue: queue)
    }

    private func receive(on connection: NWConnection, index: Int) {
        connection.receive(minimumIncompleteLength: 1, maximumLength: 512) { [weak self] data, _, isComplete, error in
            guard let self else { return }
            if let data, !data.isEmpty {
                self.takeMessages(from: Array(data), index: index).forEach { self.answer($0, on: connection) }
            }
            if error == nil, !isComplete { self.receive(on: connection, index: index) }
        }
    }

    private func takeMessages(from bytes: [UInt8], index: Int) -> [HandshakeMessage] {
        lock.lock()
        defer { lock.unlock() }
        inboxes[index] += bytes
        var messages: [HandshakeMessage] = []
        while let length = inboxes[index].first, inboxes[index].count > Int(length) {
            let kind = inboxes[index].count > 1 ? inboxes[index][1] : 0
            inboxes[index].removeFirst(Int(length) + 1)
            switch kind {
            case 0x0a: messages.append(.firstConfiguration)
            case 0x12: messages.append(.secondConfiguration)
            default: continue
            }
            handshakeCounts[index] += 1
        }
        return messages
    }

    private func answer(_ message: HandshakeMessage, on connection: NWConnection) {
        let reply: [UInt8]
        switch message {
        case .firstConfiguration: reply = TVBytes.firstConfigurationAccepted
        case .secondConfiguration: reply = TVBytes.power + TVBytes.currentApp + TVBytes.volume
        }
        connection.send(content: Data(reply), completion: .contentProcessed { _ in })
    }
}

private final class StateLog {
    private let lock = NSLock()
    private var names: [String] = []
    private var paired = 0
    private var received = 0

    var pairedCount: Int { read { paired } }
    var states: [String] { read { names } }
    var bytesReceived: Int { read { received } }

    func record(_ state: RemoteManager.RemoteState) {
        lock.lock()
        defer { lock.unlock() }
        switch state {
        case .paired:
            names.append("paired")
            paired += 1
        case let .error(error): names.append("error: \(error.localizedDescription)")
        case .connected: names.append("connected")
        case .connectionPrepairing: names.append("preparing")
        case .connectionSetUp: names.append("setup")
        case .fisrtConfigMessageReceived: names.append("firstConfigReceived")
        case .firstConfigSent: names.append("firstConfigSent")
        case .secondConfigSent: names.append("secondConfigSent")
        case .idle: names.append("idle")
        }
    }

    func recordReceived(_ data: Data?) {
        lock.lock()
        defer { lock.unlock() }
        received += data?.count ?? 0
    }

    func clearStates() {
        lock.lock()
        defer { lock.unlock() }
        names.removeAll()
    }

    private func read<T>(_ value: () -> T) -> T {
        lock.lock()
        defer { lock.unlock() }
        return value()
    }
}
