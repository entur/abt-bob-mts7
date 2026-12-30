package no.entur.abt.bob.mts7.core;

/**
 * The cards which are revoked, as the verifier knows them. MTS7 (appendix A) has the terminal check the token identifier of a card against revocation
 * information, and neither it nor MTS1 or MTS4 says where that information comes from, so it comes from whoever uses this library: a list from the issuers, a
 * lookup in a backend, or whatever there is. Every factory which verifies cards must be given one, so that it is a choice not to check this, which is
 * {@linkplain #notChecked()}.
 * <p>
 * The token identifier is the thumbprint of the public key of the card (MTS1 section 2.4, see {@linkplain no.entur.abt.bob.mts7.api.Mts7Card#getThumbprint()}).
 * <p>
 * An implementation is asked for every card which is verified, possibly by several threads at once, and while the card is on the reader: it must be thread
 * safe, and answer from what it has at hand. An exception which it throws is not caught, and ends the verification of the card.
 */

public interface RevokedCards {

	/**
	 * @param thumbprint the token identifier of a card: the thumbprint of its public key, 16 bytes
	 * @return true if the card is revoked, and so is to be rejected
	 */

	boolean isRevoked(byte[] thumbprint);

	/**
	 * For a verifier which does not check whether a card is revoked, for example because there is no revocation information, or because something else
	 * checks it. A card which its issuer has revoked is then accepted.
	 *
	 * @return revoked cards which say that no card is revoked
	 */

	static RevokedCards notChecked() {
		return thumbprint -> false;
	}

}
