package no.entur.abt.bob.mts7.core.exception;

import no.entur.abt.bob.mts7.api.exception.InvalidCardMts7Exception;
import no.entur.abt.bob.mts7.mtb.UnsupportedElementEncodingException;

/**
 * The elements of the Issuer Signed Ticket Bundle of the card are encoded in a way which cannot be reproduced from their values, for example a byte string with
 * a longer length than needed, or of indefinite length (a problem on the card side). The issuer signed the elements as they are encoded, so the data which the
 * issuer signed is not known, and the card cannot be verified.
 * <p>
 * CBOR allows these encodings, but the card is to blame: anyone can encode a certificate in such a way, without the key of the issuer, so a card which is
 * forged could otherwise get the verifier blamed for it. An issuer has no reason to use them. The cause is the
 * {@linkplain UnsupportedElementEncodingException}.
 */

public class UnsupportedElementEncodingMts7Exception extends InvalidCardMts7Exception {

	private static final long serialVersionUID = 1L;

	public UnsupportedElementEncodingMts7Exception(UnsupportedElementEncodingException cause) {
		super("The elements of the Issuer Signed Ticket Bundle are encoded in a way which cannot be reproduced, so the issuer signature cannot be verified",
				cause);
	}

}
