package no.entur.abt.bob.mts7.core;

import no.entur.abt.bob.mts7.core.pki.Mts1Algorithms;
import no.entur.abt.bob.mts7.mtb.IssuerSignatureProtectedHeader;
import no.entur.abt.bob.mts7.mtb.MobileTicketBundle;

/**
 * The certificate of a card (its Mobile Ticket Bundle) as it was read, by {@linkplain Mts7CardVerifier#parse(byte[])}: it is well-formed, and nothing in it
 * is verified.
 */

public class CardCertificate {

	private final MobileTicketBundle mobileTicketBundle;
	private final IssuerSignatureProtectedHeader header;

	CardCertificate(MobileTicketBundle mobileTicketBundle, IssuerSignatureProtectedHeader header) {
		this.mobileTicketBundle = mobileTicketBundle;
		this.header = header;
	}

	// The MTB and its header can be changed, and what is verified is what they are when they are verified. So they are not handed out: a certificate
	// which has been read is only passed on to the verifier.

	MobileTicketBundle getMobileTicketBundle() {
		return mobileTicketBundle;
	}

	/**
	 * @return the Issuer Signature Protected Header, which is not null
	 */

	IssuerSignatureProtectedHeader getHeader() {
		return header;
	}

	/**
	 * The algorithm of the signatures of the card, which a reader needs for the challenge: EC and RSA do not encode the input to the internal authenticate
	 * function in the same way. It follows from the type of the public key of the card, not from alg in the header, which is the algorithm of the issuer
	 * signature.
	 *
	 * @return ES256 for an EC key, RS256 for an RSA key, or null if the key is missing or of another type
	 */

	public String getTokenAlgorithm() {
		return Mts1Algorithms.getTokenAlgorithm(header.getTpk());
	}

}
