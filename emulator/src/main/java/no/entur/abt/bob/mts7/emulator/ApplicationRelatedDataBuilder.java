package no.entur.abt.bob.mts7.emulator;

import java.io.ByteArrayOutputStream;

/**
 * Builds the TLV coded application-related data (6E) of a card (MTS7 section 4.1.1), which the card returns to GET DATA, and inside the File Management Data
 * (64) to select application. A data object is there only if it is given, and they come in the order in which a card has them: the application identifier
 * (4F), the signature counter (93 in 7A), the lifecycle status (8A) and the extended length information (7F66). Another card has the lifecycle status last
 * ({@linkplain #withLifecycleStatusLast()}), and another right after the application identifier ({@linkplain #withLifecycleStatusFirst()}).
 * <p>
 * The values need not be valid, for example an application identifier of another length than 16 bytes, but the data is always well-formed. For data which
 * is not, write out the bytes.
 */

public class ApplicationRelatedDataBuilder {

	private byte[] applicationIdentifier;
	private Integer signatureCounter;
	private Integer lifecycleStatus;
	private Integer maximumCommandApduLength;
	private Integer maximumResponseApduLength;
	private boolean lifecycleStatusFirst;
	private boolean lifecycleStatusLast;

	/**
	 * @param applicationIdentifier the application identifier, of at most 127 bytes
	 * @return this builder
	 */

	public ApplicationRelatedDataBuilder withApplicationIdentifier(byte[] applicationIdentifier) {
		this.applicationIdentifier = applicationIdentifier.clone();
		return this;
	}

	/**
	 * @param signatureCounter the number of signatures which the card has made, in three bytes
	 * @return this builder
	 */

	public ApplicationRelatedDataBuilder withSignatureCounter(int signatureCounter) {
		if (signatureCounter < 0 || signatureCounter > 0xFFFFFF) {
			throw new IllegalArgumentException("Expected a signature counter of three bytes, not " + signatureCounter);
		}
		this.signatureCounter = signatureCounter;
		return this;
	}

	/**
	 * @param lifecycleStatus the lifecycle status byte, for example 0x05 (operational)
	 * @return this builder
	 */

	public ApplicationRelatedDataBuilder withLifecycleStatus(int lifecycleStatus) {
		if (lifecycleStatus < 0 || lifecycleStatus > 0xFF) {
			throw new IllegalArgumentException("Expected a lifecycle status of one byte, not " + lifecycleStatus);
		}
		this.lifecycleStatus = lifecycleStatus;
		return this;
	}

	/**
	 * @param maximumCommandApduLength the maximum length of a command APDU, in two bytes
	 * @param maximumResponseApduLength the maximum length of a response APDU, in two bytes
	 * @return this builder
	 */

	public ApplicationRelatedDataBuilder withExtendedLengthInformation(int maximumCommandApduLength, int maximumResponseApduLength) {
		if (maximumCommandApduLength < 0 || maximumCommandApduLength > 0xFFFF || maximumResponseApduLength < 0 || maximumResponseApduLength > 0xFFFF) {
			throw new IllegalArgumentException("Expected maximum lengths of two bytes, not " + maximumCommandApduLength + " and " + maximumResponseApduLength);
		}
		this.maximumCommandApduLength = maximumCommandApduLength;
		this.maximumResponseApduLength = maximumResponseApduLength;
		return this;
	}

	/**
	 * The lifecycle status after the extended length information, as a card of Fidesmo has it, and not before it. This is instead of
	 * {@linkplain #withLifecycleStatusFirst()}.
	 *
	 * @return this builder
	 */

	public ApplicationRelatedDataBuilder withLifecycleStatusLast() {
		this.lifecycleStatusFirst = false;
		this.lifecycleStatusLast = true;
		return this;
	}

	/**
	 * The lifecycle status right after the application identifier, before the signature counter, as the Norway prototype 1 card has it. This is instead of
	 * {@linkplain #withLifecycleStatusLast()}.
	 *
	 * @return this builder
	 */

	public ApplicationRelatedDataBuilder withLifecycleStatusFirst() {
		this.lifecycleStatusLast = false;
		this.lifecycleStatusFirst = true;
		return this;
	}

	/**
	 * @return the application-related data (6E), as a card returns it to GET DATA, without the status word
	 */

	public byte[] build() {
		ByteArrayOutputStream value = new ByteArrayOutputStream();
		if (applicationIdentifier != null) {
			write(value, EmulatedMts7CardResources.tlv(0x4F, applicationIdentifier));
		}
		if (lifecycleStatusFirst) {
			writeLifecycleStatus(value);
		}
		if (signatureCounter != null) {
			byte[] counter = { (byte) (signatureCounter >>> 16), (byte) (signatureCounter >>> 8), (byte) (int) signatureCounter };
			write(value, EmulatedMts7CardResources.tlv(0x7A, EmulatedMts7CardResources.tlv(0x93, counter)));
		}
		if (!lifecycleStatusFirst && !lifecycleStatusLast) {
			writeLifecycleStatus(value);
		}
		if (maximumCommandApduLength != null) {
			// a tag of two bytes, with the two lengths as integers (02) of two bytes
			int command = maximumCommandApduLength;
			int response = maximumResponseApduLength;
			write(value, new byte[] { 0x7F, 0x66, 0x08, 0x02, 0x02, (byte) (command >>> 8), (byte) command, 0x02, 0x02, (byte) (response >>> 8), (byte) response });
		}
		if (lifecycleStatusLast) {
			writeLifecycleStatus(value);
		}
		return EmulatedMts7CardResources.tlv(0x6E, value.toByteArray());
	}

	private void writeLifecycleStatus(ByteArrayOutputStream value) {
		if (lifecycleStatus != null) {
			write(value, EmulatedMts7CardResources.tlv(0x8A, new byte[] { (byte) (int) lifecycleStatus }));
		}
	}

	/**
	 * @return the File Management Data (64) with the application-related data, as a card returns it to select application, without the status word
	 */

	public byte[] buildFileManagementData() {
		return EmulatedMts7CardResources.tlv(0x64, build());
	}

	private static void write(ByteArrayOutputStream out, byte[] bytes) {
		out.write(bytes, 0, bytes.length);
	}
}
