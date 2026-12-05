package no.entur.abt.bob.mts7.api;

import java.time.Instant;
import java.util.Arrays;
import java.util.Objects;

public class Mts7Card {

	private boolean verifiedPrivateKeyPresent;
	private boolean verifiedTrustChain;

	private Integer participantIdentifier;
	private Integer version;
	private byte[] serial;

	private Integer signatureCounter;
	private LifecycleStatus lifecycleStatus;

	private int maximumCommandApduLength = -1;
	private int maximumResponseApduLength = -1;

	private byte[] thumbprint;

	// from the certificate of the card (the Issuer Signature Protected Header)
	private String issuerIdentifier;
	private String issuerKeyIdentifier;
	private Instant notBefore;
	private Instant expires;

	public Mts7Card() {
	}

	/**
	 * Copy constructor, for taking a snapshot of a card which is still being filled in by another thread. Note that the snapshot is only consistent if the
	 * other thread is not modifying the card while it is copied.
	 *
	 * @param other card to copy
	 */

	public Mts7Card(Mts7Card other) {
		this.verifiedPrivateKeyPresent = other.verifiedPrivateKeyPresent;
		this.verifiedTrustChain = other.verifiedTrustChain;
		this.participantIdentifier = other.participantIdentifier;
		this.version = other.version;
		this.serial = other.serial != null ? other.serial.clone() : null;
		this.signatureCounter = other.signatureCounter;
		this.lifecycleStatus = other.lifecycleStatus;
		this.maximumCommandApduLength = other.maximumCommandApduLength;
		this.maximumResponseApduLength = other.maximumResponseApduLength;
		this.thumbprint = other.thumbprint != null ? other.thumbprint.clone() : null;
		this.issuerIdentifier = other.issuerIdentifier;
		this.issuerKeyIdentifier = other.issuerKeyIdentifier;
		this.notBefore = other.notBefore;
		this.expires = other.expires;
	}

	public boolean isVerifiedPrivateKeyPresent() {
		return verifiedPrivateKeyPresent;
	}

	public void setVerifiedPrivateKeyPresent(boolean verified) {
		this.verifiedPrivateKeyPresent = verified;
	}

	public void setVerifiedTrustChain(boolean trustChainVerified) {
		this.verifiedTrustChain = trustChainVerified;
	}

	public boolean isVerifiedTrustChain() {
		return verifiedTrustChain;
	}

	public Integer getSignatureCounter() {
		return signatureCounter;
	}

	public void setSignatureCounter(Integer signatureCounter) {
		this.signatureCounter = signatureCounter;
	}

	public LifecycleStatus getLifecycleStatus() {
		return lifecycleStatus;
	}

	public void setLifecycleStatus(LifecycleStatus lifecycleStatus) {
		this.lifecycleStatus = lifecycleStatus;
	}

	public int getMaximumCommandApduLength() {
		return maximumCommandApduLength;
	}

	public boolean hasMaximumCommandApduLength() {
		return maximumCommandApduLength != -1;
	}

	public void setMaximumCommandApduLength(int maximumCommandApduLength) {
		this.maximumCommandApduLength = maximumCommandApduLength;
	}

	public int getMaximumResponseApduLength() {
		return maximumResponseApduLength;
	}

	public boolean hasMaximumResponseApduLength() {
		return maximumResponseApduLength != -1;
	}

	public void setMaximumResponseApduLength(int maximumResponseApduLength) {
		this.maximumResponseApduLength = maximumResponseApduLength;
	}

	/**
	 * The participant identifier in the application identifier of the card (MTS7 section 3.1.2). The application identifier is not signed, but the factories
	 * and processors which verify cards only accept a participant identifier which is the issuer of the card certificate. So for a card whose trust chain is
	 * verified, this is the issuer which signed its certificate.
	 *
	 * @return the participant identifier, or null if not read
	 */

	public Integer getParticipantIdentifier() {
		return participantIdentifier;
	}

	public void setParticipantIdentifier(Integer participantIdentifier) {
		this.participantIdentifier = participantIdentifier;
	}

	public Integer getVersion() {
		return version;
	}

	public void setVersion(Integer version) {
		this.version = version;
	}

	/**
	 * The serial in the application identifier of the card (MTS7 section 3.1.2). The application identifier is not signed, and there is nothing to check the
	 * serial against, so it is as the card (or whoever is between the card and the verifier) says, also for a verified card. Use the
	 * {@linkplain #getThumbprint() thumbprint} to identify a card.
	 *
	 * @return the serial (7 bytes), or null if not read
	 */

	public byte[] getSerial() {
		return serial;
	}

	public void setSerial(byte[] serial) {
		this.serial = serial;
	}

	public void setThumbprint(byte[] thumbprint) {
		this.thumbprint = thumbprint;
	}

	public boolean hasThumbprint() {
		return thumbprint != null;
	}

	public boolean hasSerial() {
		return serial != null;
	}

	public byte[] getThumbprint() {
		return thumbprint;
	}

	public boolean hasParticipantIdentifier() {
		return participantIdentifier != null;
	}

	/**
	 * The issuer of the certificate of the card (<code>iid</code> in the Issuer Signature Protected Header, MTS1), as it is in the certificate.
	 * <p>
	 * This, {@linkplain #getIssuerKeyIdentifier()}, {@linkplain #getNotBefore()} and {@linkplain #getExpires()} are from the certificate, which the issuer
	 * signed. They are only as the issuer wrote them if {@linkplain #isVerifiedTrustChain()}: otherwise the issuer signature was not checked, and whoever made
	 * the card may have written anything.
	 *
	 * @return the issuer identifier, or null if the certificate was not read
	 */

	public String getIssuerIdentifier() {
		return issuerIdentifier;
	}

	public void setIssuerIdentifier(String issuerIdentifier) {
		this.issuerIdentifier = issuerIdentifier;
	}

	/**
	 * The key which the issuer signed the certificate of the card with (<code>kid</code> in the Issuer Signature Protected Header, MTS1), for example to tell
	 * which cards were signed with a key which is no longer to be trusted. See {@linkplain #getIssuerIdentifier()} for when it can be trusted.
	 *
	 * @return the identifier of the issuer key, or null if the certificate was not read
	 */

	public String getIssuerKeyIdentifier() {
		return issuerKeyIdentifier;
	}

	public void setIssuerKeyIdentifier(String issuerKeyIdentifier) {
		this.issuerKeyIdentifier = issuerKeyIdentifier;
	}

	/**
	 * From when the certificate of the card is valid (<code>nbf</code> in the Issuer Signature Protected Header, MTS1 section 2.4). A validator MUST reject
	 * the card before this time (MTS1), but this library does not check it against the time: a card whose certificate is not valid yet is verified like any
	 * other, so check it, with {@linkplain #isCertificateValidAt(Instant)}. See {@linkplain #getIssuerIdentifier()} for when it can be trusted.
	 *
	 * @return the time from which the certificate is valid, or null if the certificate does not say, or was not read
	 */

	public Instant getNotBefore() {
		return notBefore;
	}

	public void setNotBefore(Instant notBefore) {
		this.notBefore = notBefore;
	}

	/**
	 * When the certificate of the card expires (<code>exp</code> in the Issuer Signature Protected Header, MTS1 section 2.4). A validator MUST reject the
	 * card after this time (MTS1), but this library does not check it against the time: a card whose certificate has expired is verified like any other, so
	 * check it, with {@linkplain #isCertificateValidAt(Instant)}. See {@linkplain #getIssuerIdentifier()} for when it can be trusted.
	 *
	 * @return the time at which the certificate expires, or null if the certificate does not say, or was not read
	 */

	public Instant getExpires() {
		return expires;
	}

	public void setExpires(Instant expires) {
		this.expires = expires;
	}

	/**
	 * Whether the certificate of the card is valid at a time, which this library does not check when it verifies a card: not before
	 * {@linkplain #getNotBefore()}, and not after {@linkplain #getExpires()} (MTS1 section 2.4, which says that a validator MUST reject the card otherwise).
	 * A certificate which does not say from when it is valid is valid from when it was issued, and one which does not say when it expires does not expire,
	 * so a card without a certificate which was read is valid at any time: this is about the time only, and says nothing about whether the card is
	 * verified. See {@linkplain #getIssuerIdentifier()} for when the validity period can be trusted.
	 *
	 * <pre>
	 * if (!card.isCertificateValidAt(Instant.now())) {
	 * 	// reject the card
	 * }
	 * </pre>
	 *
	 * @param time the time, usually now
	 * @return false if the time is before the certificate is valid, or after it has expired
	 */

	public boolean isCertificateValidAt(Instant time) {
		Objects.requireNonNull(time, "time");
		if (notBefore != null && time.isBefore(notBefore)) {
			return false;
		}
		return expires == null || !time.isAfter(expires);
	}

	@Override
	public int hashCode() {
		final int prime = 31;
		int result = 1;
		result = prime * result + Arrays.hashCode(serial);
		result = prime * result + Arrays.hashCode(thumbprint);
		result = prime * result + Objects.hash(lifecycleStatus, maximumCommandApduLength, maximumResponseApduLength, participantIdentifier, signatureCounter,
				verifiedPrivateKeyPresent, verifiedTrustChain, version, issuerIdentifier, issuerKeyIdentifier, notBefore, expires);
		return result;
	}

	@Override
	public boolean equals(Object obj) {
		if (this == obj)
			return true;
		if (obj == null)
			return false;
		if (getClass() != obj.getClass())
			return false;
		Mts7Card other = (Mts7Card) obj;
		return lifecycleStatus == other.lifecycleStatus && maximumCommandApduLength == other.maximumCommandApduLength
				&& maximumResponseApduLength == other.maximumResponseApduLength && Objects.equals(participantIdentifier, other.participantIdentifier)
				&& Arrays.equals(serial, other.serial) && Objects.equals(signatureCounter, other.signatureCounter)
				&& Arrays.equals(thumbprint, other.thumbprint) && verifiedPrivateKeyPresent == other.verifiedPrivateKeyPresent
				&& verifiedTrustChain == other.verifiedTrustChain && Objects.equals(version, other.version)
				&& Objects.equals(issuerIdentifier, other.issuerIdentifier) && Objects.equals(issuerKeyIdentifier, other.issuerKeyIdentifier)
				&& Objects.equals(notBefore, other.notBefore) && Objects.equals(expires, other.expires);
	}

}
