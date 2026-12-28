package no.entur.abt.bob.mts7.core.exception;

import no.entur.abt.bob.mts7.api.exception.VerifierMts7Exception;
import no.entur.abt.bob.mts7.core.UnknownIssuerKeyPolicy;
import no.entur.abt.bob.mts7.core.UpdatableVerifyMts7CardFactorySupplier;

/**
 * The issuer key of the card is not among the issuer public keys, which may be out of date (a problem with the verifier), as an
 * {@linkplain UnknownIssuerKeyPolicy} decided. Also for any card while there are no issuer public keys to use, as when the participant metadata is no longer
 * valid and the verifier is to stop then (see {@linkplain UpdatableVerifyMts7CardFactorySupplier.Builder#withStopWhenExpired(boolean)}). If the keys are up to
 * date, the card is to blame instead: {@linkplain UnknownIssuerKeyInvalidCardMts7Exception}.
 */

public class OutdatedIssuerKeysException extends VerifierMts7Exception {

	private static final long serialVersionUID = 1L;

	private final long issuerId;
	private final String keyId;

	/**
	 * Constructor.
	 *
	 * @param issuerId issuer id (iid) from the certificate of the card
	 * @param keyId    key id (kid) from the certificate of the card
	 */

	public OutdatedIssuerKeysException(long issuerId, String keyId) {
		super("No issuer public key " + keyId + " of participant " + issuerId + " to use, and the issuer public keys may be out of date");
		this.issuerId = issuerId;
		this.keyId = keyId;
	}

	/**
	 * @return the issuer id (iid) from the certificate of the card, i.e. the participant id
	 */

	public long getIssuerId() {
		return issuerId;
	}

	/**
	 * @return the key id (kid) from the certificate of the card
	 */

	public String getKeyId() {
		return keyId;
	}

}
