package no.entur.abt.bob.mts7.core.exception;

import no.entur.abt.bob.mts7.api.VerifierMts7Exception;
import no.entur.abt.bob.mts7.mtb.UnsupportedElementEncodingException;

/**
 * The elements of the Issuer Signed Ticket Bundle of the card are encoded in a way which cannot be reproduced from their values, for example a byte string with
 * a longer length than needed, or of indefinite length (a problem with the verifier). The issuer signed the elements as they are encoded, so the data which the
 * issuer signed is not known, and the card cannot be verified. CBOR allows these encodings, so the card is not to blame. The cause is the
 * {@linkplain UnsupportedElementEncodingException}.
 */

public class UnsupportedElementEncodingMts7Exception extends VerifierMts7Exception {

	private static final long serialVersionUID = 1L;

	public UnsupportedElementEncodingMts7Exception(UnsupportedElementEncodingException cause) {
		super("The elements of the Issuer Signed Ticket Bundle are encoded in a way which cannot be reproduced, so the issuer signature cannot be verified",
				cause);
	}

}
