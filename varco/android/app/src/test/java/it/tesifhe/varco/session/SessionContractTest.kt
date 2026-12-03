package it.tesifhe.varco.session

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/** The client-side checks must agree with `mobile/server/sessions.py` and the iOS client. */
class SessionContractTest {
    private val family = "👨‍👩‍👧" // 5 code points, 1 grapheme

    @Test fun labelsMatchServerRule() {
        // Same cases as the Swift/Python comparison: expected server outcome after strip().
        val cases = mapOf(
            "" to false, "   " to false, "a".repeat(80) to true, "a".repeat(81) to false,
            "  " + "b".repeat(80) + "  " to true, family.repeat(16) to true, family.repeat(17) to false,
            "tab\there" to false, "ok\u007f" to false, "Ada Lovelace" to true, "José Ñ" to true,
        )
        cases.forEach { (value, valid) -> assertEquals(value, valid, SessionRules.isValidLabel(value)) }
        assertNull(SessionRules.labelProblem(""))
    }

    @Test fun templateDomain() {
        assertTrue(SessionRules.templateIsInDomain(List(512) { if (it < 113) 3L else 0L }))  // norm 1017 ≤ 1024
        assertFalse(SessionRules.templateIsInDomain(List(512) { 0L }))
        assertFalse(SessionRules.templateIsInDomain(List(512) { 2L }))           // norm 2048 > 1024
        assertFalse(SessionRules.templateIsInDomain(List(511) { 1L }))           // wrong length
        assertFalse(SessionRules.templateIsInDomain(List(512) { if (it == 0) 4L else 0L }))
    }

    @Test fun invitations() {
        val token = "abcdefghijklmnopqrstuvwxyz0123456789ABCD"
        assertEquals(ParsedRoomInvite("https://varco.example.org", token),
            ParsedRoomInvite.parse("https://varco.example.org/#varco-invite=$token"))
        assertEquals("https://h.example:8443", ParsedRoomInvite.parse("https://h.example:8443#varco-invite=$token").address)
        listOf(
            "http://varco.example.org/#varco-invite=$token",       // HTTP outside local development
            "https://varco.example.org/path#varco-invite=$token",   // path
            "https://varco.example.org/?a=1#varco-invite=$token",   // query
            "https://user@varco.example.org/#varco-invite=$token",  // credentials
            "https://varco.example.org/#varco-invite=short",
            "https://varco.example.org/",
        ).forEach { assertThrows(it, IllegalArgumentException::class.java) { ParsedRoomInvite.parse(it) } }
    }

    @Test fun sessionExpiry() {
        val saved = SessionCredentials("https://h.example", "room", "member", "token", "Studio", null, 1_800_000_000.5)
        assertEquals(saved, SessionCredentials.fromJson(saved.toJson()))
        // Sessions saved by older builds have no expiry.
        val old = org.json.JSONObject(saved.toJson().toString()).apply { remove("expires_at") }
        assertNull(SessionCredentials.fromJson(old).expiresAt)
        val snapshot = org.json.JSONObject().put("room_id", "room").put("name", "Studio").put("expires_at", 1_800_000_000.5)
        assertEquals(1_800_000_000.5, RoomSnapshot.fromJson(snapshot).expiresAt!!, 0.0)
        assertNull(RoomSnapshot.fromJson(snapshot.put("expires_at", org.json.JSONObject.NULL)).expiresAt)
    }

    @Test fun errorCodes() {
        assertEquals(35, ServerErrorCode.entries.size)
        assertEquals(ServerErrorCode.entries.size, ServerErrorCode.entries.map { it.code }.toSet().size)
        val known = ServerException(409, "duplicate_name", "nome già presente nella sessione")
        assertEquals("Nella sessione c’è già un volto con questo nome. Scegli un altro nome. (duplicate_name)", known.describe(true))
        assertEquals("Nella sessione c’è già un volto con questo nome. Scegli un altro nome.", known.describe(false))
        assertEquals("testo del server", ServerException(409, "future_code", "testo del server").describe(false))
        assertEquals("Il server è occupato. Attendi un momento e riprova.", ServerException(503, null, null).describe(true))
    }
}
