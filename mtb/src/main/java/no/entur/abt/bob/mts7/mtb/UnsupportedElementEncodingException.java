package no.entur.abt.bob.mts7.mtb;

import java.io.IOException;

/**
 * The Issuer Signed Ticket Bundle is valid CBOR, but its elements are encoded in a way which cannot be reproduced from their values, for example a byte string
 * with a longer length than needed, or of indefinite length. The issuer signs the bundle as it is encoded, so the data which the issuer signed is not known,
 * and the issuer signature cannot be verified.
 * <p>
 * Although CBOR allows these encodings (so the bundle itself is well-formed CBOR), card verification still treats this as a problem on the card side (via
 * {@code UnsupportedElementEncodingMts7Exception}), because anyone can encode a bundle this way without the issuer's key.
 */

public class UnsupportedElementEncodingException extends IOException {

	private static final long serialVersionUID = 1L;

	public UnsupportedElementEncodingException(String message) {
		super(message);
	}
}
