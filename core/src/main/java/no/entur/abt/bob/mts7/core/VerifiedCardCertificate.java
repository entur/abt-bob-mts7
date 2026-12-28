package no.entur.abt.bob.mts7.core;

import java.time.Instant;

import no.entur.abt.bob.mts7.api.Mts7Card;
import no.entur.abt.bob.mts7.api.exception.InvalidCardMts7Exception;
import no.entur.abt.bob.mts7.core.exception.ValidityPeriodInvalidCardMts7Exception;
import no.entur.abt.bob.mts7.core.pki.IccPublicKey;
import no.entur.abt.bob.mts7.mtb.IssuerSignatureProtectedHeader;

/**
 * The certificate of a card which has passed {@linkplain Mts7CardVerifier#verify(CardCertificate)}: the public key of the card, and its thumbprint, which
 * is not that of a revoked card. Whether the certificate is from its issuer is only known if the {@linkplain #isTrustChainVerified() trust chain is
 * verified}.
 */

public class VerifiedCardCertificate {

	private final IssuerSignatureProtectedHeader header;
	private final IccPublicKey iccPublicKey;
	private final byte[] thumbprint;
	private final boolean trustChainVerified;

	// whether the card has proved that it has the private key for the public key of this certificate, in the read which this certificate is of
	private volatile boolean privateKeyVerified;

	// parsed on the first valid apply(Mts7Card), so applying the same certificate again does not re-parse the timestamps
	private volatile Validity validity;

	private static final class Validity {
		private final Instant notBefore;
		private final Instant expires;

		private Validity(Instant notBefore, Instant expires) {
			this.notBefore = notBefore;
			this.expires = expires;
		}
	}

	VerifiedCardCertificate(IssuerSignatureProtectedHeader header, IccPublicKey iccPublicKey, byte[] thumbprint, boolean trustChainVerified) {
		this.header = header;
		this.iccPublicKey = iccPublicKey;
		this.thumbprint = thumbprint;
		this.trustChainVerified = trustChainVerified;
	}

	// the header can be changed, so it is not handed out: what it says of the card is noted on the card by apply(..)
	IssuerSignatureProtectedHeader getHeader() {
		return header;
	}

	public IccPublicKey getIccPublicKey() {
		return iccPublicKey;
	}

	public byte[] getThumbprint() {
		return thumbprint.clone();
	}

	/**
	 * @return whether the issuer signature of the certificate was verified with a key of the issuer (door 2)
	 */

	public boolean isTrustChainVerified() {
		return trustChainVerified;
	}

	/**
	 * @return whether the card has proved that it has the private key (door 3), with
	 *         {@linkplain Mts7CardVerifier#verifyPrivateKey(VerifiedCardCertificate, byte[], byte[])}. A certificate is of one read of a card: the card
	 *         proves it again the next time it is read.
	 */

	public boolean isPrivateKeyVerified() {
		return privateKeyVerified;
	}

	void setPrivateKeyVerified() {
		this.privateKeyVerified = true;
	}

	/**
	 * Note on the card what is known of it from its certificate: whether its trust chain is verified, its thumbprint, and what the certificate says about
	 * itself (see {@linkplain VerifyMts7CardFactory#setCertificate(Mts7Card, IssuerSignatureProtectedHeader)}). Before the signature of the card is
	 * verified, so that a certificate which is not as specified is what the card is to blame for.
	 * <p>
	 * The card is as this certificate has it afterwards, also if something was noted on it before: its trust chain is verified only if that of this
	 * certificate is, and its private key is not verified, as that comes after this.
	 *
	 * @param card the card
	 * @throws ValidityPeriodInvalidCardMts7Exception if the certificate has expired, or is not valid yet (a problem on the card side)
	 * @throws InvalidCardMts7Exception               if the validity period of the certificate is not written as timestamps (a problem on the card side)
	 */

	public void apply(Mts7Card card) throws InvalidCardMts7Exception {
		card.setVerifiedPrivateKeyPresent(false);
		card.setVerifiedTrustChain(trustChainVerified);
		// not the array of this certificate, which the card hands out
		card.setThumbprint(thumbprint.clone());
		Validity parsed = this.validity;
		if (parsed == null) {
			VerifyMts7CardFactory.setCertificate(card, header);
			this.validity = new Validity(card.getNotBefore(), card.getExpires());
		} else {
			card.setIssuerIdentifier(header.getIid());
			card.setIssuerKeyIdentifier(header.getKid());
			card.setNotBefore(parsed.notBefore);
			card.setExpires(parsed.expires);
		}
		// MTS1 section 2.4: a validator MUST reject the card
		if (!card.isCertificateValidAt(Instant.now())) {
			throw new ValidityPeriodInvalidCardMts7Exception(card.getNotBefore(), card.getExpires());
		}
	}

}
