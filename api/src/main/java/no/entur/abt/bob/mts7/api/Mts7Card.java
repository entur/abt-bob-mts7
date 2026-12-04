package no.entur.abt.bob.mts7.api;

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

	@Override
	public int hashCode() {
		final int prime = 31;
		int result = 1;
		result = prime * result + Arrays.hashCode(serial);
		result = prime * result + Arrays.hashCode(thumbprint);
		result = prime * result + Objects.hash(lifecycleStatus, maximumCommandApduLength, maximumResponseApduLength, participantIdentifier, signatureCounter,
				verifiedPrivateKeyPresent, verifiedTrustChain, version);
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
				&& verifiedTrustChain == other.verifiedTrustChain && Objects.equals(version, other.version);
	}

}
