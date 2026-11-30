package no.entur.abt.bob.mts7.mtb;

import java.io.IOException;

/**
 * The Issuer Signed Ticket Bundle is valid CBOR, but its elements are encoded in a way which cannot be reproduced from their values, for example a byte string
 * with a longer length than needed, or of indefinite length. The issuer signs the bundle as it is encoded, so the data which the issuer signed is not known,
 * and the issuer signature cannot be verified.
 * <p>
 * This is not a problem with the card: CBOR allows these encodings.
 */

public class UnsupportedElementEncodingException extends IOException {

	private static final long serialVersionUID = 1L;

	public UnsupportedElementEncodingException(String message) {
		super(message);
	}
}
