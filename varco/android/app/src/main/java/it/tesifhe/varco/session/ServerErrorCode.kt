package it.tesifhe.varco.session

/**
 * Stable error codes sent by the session server (`code` in the JSON error body), with the message
 * the app shows. Mirrors the iOS `ServerErrorCode.swift`; `mobile/server/test_error_codes.py`
 * checks that every code the server raises is listed in both apps.
 */
enum class ServerErrorCode(val code: String, val message: String) {
    INVALID_TEXT("invalid_text", "Il nome non è valido. Usa al massimo 80 caratteri e niente a capo."),
    UPLOAD_INCOMPLETE("upload_incomplete", "Il caricamento si è interrotto. Riprova con una connessione stabile."),
    UPLOAD_IN_PROGRESS("upload_in_progress", "Questo dispositivo sta già caricando la propria chiave. Attendi che finisca."),
    PAYLOAD_TOO_LARGE("payload_too_large", "I dati inviati superano il limite del server. Riprova con un’altra acquisizione."),
    BAD_REQUEST("bad_request", "Il server non ha accettato la richiesta. Aggiorna l’app e riprova."),
    NOT_FOUND("not_found", "Il server non riconosce questa richiesta. Potrebbe usare una versione diversa di Varco."),
    FORBIDDEN_ORIGIN("forbidden_origin", "Il server non accetta richieste da questa app. Controlla l’indirizzo del server."),
    UNAUTHORIZED("unauthorized", "Questo dispositivo non è più autorizzato in questa sessione. Chiedi all’host un nuovo invito."),
    SESSION_ENDED("session_ended", "La sessione è terminata o questo dispositivo ne è stato rimosso."),
    HOST_ONLY("host_only", "Solo l’host della sessione può farlo."),
    AWAITING_APPROVAL("awaiting_approval", "L’host non ha ancora approvato questo dispositivo."),
    CREATION_UNAUTHORIZED("creation_unauthorized", "Questo server richiede un codice di creazione valido. Inseriscilo tra le opzioni server della nuova sessione, nel campo del codice."),
    TOO_MANY_SESSIONS("too_many_sessions", "Il server ha raggiunto il numero massimo di sessioni attive. Riprova più tardi."),
    RATE_LIMITED("rate_limited", "Troppe sessioni create di recente. Riprova tra un minuto."),
    PRESET_UNAVAILABLE("preset_unavailable", "La galleria scelta non è più disponibile sul server. Scegline un’altra."),
    INVITE_INVALID("invite_invalid", "L’invito non è valido o è scaduto. Chiedi all’host un nuovo QR."),
    SESSION_FULL("session_full", "La sessione ha già il numero massimo di dispositivi. Chiedi all’host di rimuoverne uno."),
    MEMBER_NOT_FOUND("member_not_found", "Il dispositivo non fa più parte della sessione. Aggiorna l’elenco e riprova."),
    MEMBER_NOT_REVOCABLE("member_not_revocable", "Non puoi rimuovere questo dispositivo: è l’host della sessione."),
    INVALID_IDENTITY("invalid_identity", "I dati del volto non sono validi. Riprova l’acquisizione."),
    TEMPLATE_INVALID("template_invalid", "I dati del volto non sono validi. Riprova l’acquisizione."),
    TEMPLATE_OUT_OF_DOMAIN("template_out_of_domain", "Questa acquisizione non ha prodotto dati del volto validi. Riprova con il volto ben illuminato e centrato."),
    TEMPLATE_REJECTED("template_rejected", "Il server ha rifiutato i dati del volto. Riprova l’acquisizione."),
    DUPLICATE_NAME("duplicate_name", "Nella sessione c’è già un volto con questo nome. Scegli un altro nome."),
    IDENTITY_NOT_FOUND("identity_not_found", "Questo volto non è più nella galleria. Aggiorna l’elenco."),
    GALLERY_FULL("gallery_full", "La galleria della sessione è completa. Crea una nuova sessione per registrare altri volti."),
    GALLERY_CHANGED("gallery_changed", "La galleria è cambiata nel frattempo. Riprova."),
    GALLERY_NOT_READY("gallery_not_ready", "La galleria non è ancora pronta per il riconoscimento. Attendi qualche secondo."),
    KEY_MISSING("key_missing", "Questo dispositivo deve ancora caricare la propria chiave. Completa la preparazione."),
    KEY_MISMATCH("key_mismatch", "Il server ha una chiave diversa da quella di questo dispositivo. Esci dalla sessione e unisciti di nuovo."),
    KEYS_IMMUTABLE("keys_immutable", "Le chiavi di questo dispositivo sono già registrate e non possono essere sostituite. Per usare chiavi nuove, unisciti di nuovo con un nuovo invito."),
    EVALUATOR_UNAVAILABLE("evaluator_unavailable", "Il server non riesce a calcolare in questo momento. Riprova tra poco."),
    EVALUATOR_POOL_EXHAUSTED("evaluator_pool_exhausted", "Il server non ha risorse libere per un altro dispositivo. Riprova più tardi."),
    EVALUATOR_ERROR("evaluator_error", "Il server ha risposto in modo non valido. Riprova."),
    INTERNAL_ERROR("internal_error", "Il server ha avuto un errore interno. Riprova.");

    companion object {
        fun from(code: String?): ServerErrorCode? = entries.firstOrNull { it.code == code }
    }
}

/** A rejected session-server request: HTTP status, stable code and the server's fallback text. */
class ServerException(val status: Int, val code: String?, serverMessage: String?) : Exception(serverMessage) {
    private val fallback = serverMessage?.takeIf { it.isNotBlank() } ?: when (status) {
        401, 403 -> "Il server non ha accettato la credenziale del dispositivo."
        429, 503 -> "Il server è occupato. Attendi un momento e riprova."
        else -> "Il server ha risposto con un errore ($status)."
    }

    /** The app's message for the code; with technical details, the code itself is appended. */
    fun describe(showCode: Boolean): String {
        val text = ServerErrorCode.from(code)?.message ?: fallback
        return if (showCode && code != null) "$text ($code)" else text
    }
}
