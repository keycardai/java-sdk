package ai.keycard.oauth;

/** A credential, placement method, origin, or redirect was refused. */
public final class CredentialPlacementException extends KeycardException {
    private static final long serialVersionUID = 1L;

    /** The credential placement error code. */
    private final String reason;

    CredentialPlacementException(String reason, String message) {
        super(message);
        this.reason = reason;
    }

    /**
     * The credential placement error code.
     * @return the reason
     */
    public String reason() {
        return reason;
    }
}
