package no.entur.abt.bob.mts7.core.exception;

import no.entur.abt.bob.mts7.api.exception.InvalidCardMts7Exception;
import no.entur.abt.bob.mts7.api.util.ByteArrayHexStringConverter;

/**
 * The card is revoked: its token identifier is among the revoked cards which the verifier was given (see {@linkplain no.entur.abt.bob.mts7.core.RevokedCards})
 * (a problem on the card side).
 */

public class RevokedCardInvalidCardMts7Exception extends InvalidCardMts7Exception {

	private static final long serialVersionUID = 1L;

	private final byte[] thumbprint;

	/**
	 * @param thumbprint the token identifier of the card
	 */

	public RevokedCardInvalidCardMts7Exception(byte[] thumbprint) {
		super("Card " + ByteArrayHexStringConverter.toHexString(thumbprint) + " is revoked");
		this.thumbprint = thumbprint.clone();
	}

	/**
	 * @return the token identifier of the card: the thumbprint of its public key
	 */

	public byte[] getThumbprint() {
		return thumbprint.clone();
	}
}
