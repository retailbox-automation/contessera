"""Local client refusal codes (protocol §9, §12, §14.4), not HTTP codes."""


class ProtocolError(Exception):
    code = "PROTOCOL_ERROR"

    def __init__(self, message: str = ""):
        super().__init__(message or self.code)


class AbortDegenerateDH(ProtocolError):
    # §9.1 item 5: the sender aborts sending, all-zero DH material is never used
    code = "ABORT_DEGENERATE_DH"


class RejectedDegenerateDH(ProtocolError):
    # §12 step 4: the same check on receipt
    code = "REJECTED_DEGENERATE_DH"


class AbortPrekeySignature(ProtocolError):
    # §9.1 item 1: invalid prekey signature against the pinned key
    code = "ABORT_PREKEY_SIGNATURE"


class RejectedInvalidSignature(ProtocolError):
    code = "REJECTED_INVALID_SIGNATURE"


class RejectedUnknownAlg(ProtocolError):
    code = "REJECTED_UNKNOWN_ALG"


class RejectedPrekeyNotFound(ProtocolError):
    code = "REJECTED_PREKEY_NOT_FOUND"


class RejectedDecryptionFailed(ProtocolError):
    code = "REJECTED_DECRYPTION_FAILED"


class RejectedMalformedPlaintext(ProtocolError):
    code = "REJECTED_MALFORMED_PLAINTEXT"


class RejectedMalformedEnvelope(ProtocolError):
    code = "REJECTED_MALFORMED_ENVELOPE"


class StorageError(ProtocolError):
    code = "STORAGE_ERROR"
