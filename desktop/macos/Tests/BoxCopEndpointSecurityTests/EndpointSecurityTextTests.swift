import XCTest
import EndpointSecurity
@testable import BoxCopEndpointSecurity

final class EndpointSecurityTextTests: XCTestCase {
    func testNullEmptySigningMetadataDoesNotCrash() {
        XCTAssertEqual(EndpointSecurityText.decode(es_string_token_t(length: 0, data: nil)), "")
        XCTAssertEqual(EndpointSecurityText.decode(es_string_token_t(length: 10, data: nil)), "")
    }
    func testUsesTokenLengthWithoutRequiringNullTermination() {
        let bytes: [CChar] = [65, 66, 67]
        bytes.withUnsafeBufferPointer { buffer in
            XCTAssertEqual(EndpointSecurityText.decode(es_string_token_t(length: 2, data: buffer.baseAddress)), "AB")
        }
    }
}

final class CredentialESResponseTests: XCTestCase {
    /// ES kills a client that leaves an AUTH event unanswered, and rejects a response sent
    /// with the wrong API. Every subscribed AUTH event must map to the right one.
    func testEverySubscribedAuthEventGetsTheRequiredResponseAPI() {
        let auth = CredentialSecurityClient.subscriptions.filter {
            ![ES_EVENT_TYPE_NOTIFY_EXEC, ES_EVENT_TYPE_NOTIFY_FORK, ES_EVENT_TYPE_NOTIFY_EXIT].contains($0)
        }
        XCTAssertEqual(Set(auth.map(\.rawValue)), Set([ES_EVENT_TYPE_AUTH_OPEN, ES_EVENT_TYPE_AUTH_RENAME, ES_EVENT_TYPE_AUTH_LINK,
                                                       ES_EVENT_TYPE_AUTH_CLONE, ES_EVENT_TYPE_AUTH_EXCHANGEDATA, ES_EVENT_TYPE_AUTH_COPYFILE].map(\.rawValue)))
        XCTAssertEqual(CredentialESResponse.kind(event: ES_EVENT_TYPE_AUTH_OPEN, action: ES_ACTION_TYPE_AUTH), .flags)
        for event in auth where event != ES_EVENT_TYPE_AUTH_OPEN {
            XCTAssertEqual(CredentialESResponse.kind(event: event, action: ES_ACTION_TYPE_AUTH), .auth, "\(event.rawValue)")
        }
        for event in [ES_EVENT_TYPE_NOTIFY_EXEC, ES_EVENT_TYPE_NOTIFY_FORK, ES_EVENT_TYPE_NOTIFY_EXIT] {
            XCTAssertEqual(CredentialESResponse.kind(event: event, action: ES_ACTION_TYPE_NOTIFY), .none)
        }
    }
}
