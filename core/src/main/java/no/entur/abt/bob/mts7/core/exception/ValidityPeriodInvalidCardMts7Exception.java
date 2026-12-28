package no.entur.abt.bob.mts7.core.exception;

import java.time.Instant;

import no.entur.abt.bob.mts7.api.exception.InvalidCardMts7Exception;

/**
 * The certificate of the card has expired, or is not valid yet (<code>exp</code> and <code>nbf</code>, MTS1 section 2.4) (a problem on the card side).
 */

public class ValidityPeriodInvalidCardMts7Exception extends InvalidCardMts7Exception {

	private static final long serialVersionUID = 1L;

	private final Instant notBefore;
	private final Instant expires;

	/**
	 * @param notBefore from when the certificate is valid, or null if it does not say
	 * @param expires   when the certificate expires, or null if it does not say
	 */

	public ValidityPeriodInvalidCardMts7Exception(Instant notBefore, Instant expires) {
		super("The certificate of the card is not valid now: not before " + notBefore + ", expires " + expires);
		this.notBefore = notBefore;
		this.expires = expires;
	}

	/**
	 * @return from when the certificate is valid, or null if it does not say
	 */

	public Instant getNotBefore() {
		return notBefore;
	}

	/**
	 * @return when the certificate expires, or null if it does not say
	 */

	public Instant getExpires() {
		return expires;
	}
}
