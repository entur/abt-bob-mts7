package no.entur.abt.bob.mts7.mtb;

/**
 * A Mobile Ticket Bundle which does not conform to MTS1, as {@linkplain MobileTicketBundleValidator} found it. The message says what, where, and which section
 * of MTS1 requires it.
 */

public class MobileTicketBundleValidationException extends Exception {

	private static final long serialVersionUID = 1L;

	public MobileTicketBundleValidationException(String message) {
		super(message);
	}

	public MobileTicketBundleValidationException(String message, Throwable cause) {
		super(message, cause);
	}
}
