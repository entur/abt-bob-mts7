package no.entur.abt.bob.mts7.test.emulator;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.function.UnaryOperator;

import no.entur.abt.bob.mts7.mtb.IssuerSignatureProtectedHeader;
import no.entur.abt.bob.mts7.mtb.MobileTicketBundle;
import no.entur.abt.bob.mts7.mtb.MobileTicketBundleWriter;
import no.entur.abt.bob.mts7.mtb.TokenPublicKey;
import no.entur.abt.bob.mts7.test.SimulatedCard;
import no.entur.abt.bob.mts7.test.emulator.authenticate.SigningInternalAuthenticate;
import no.entur.abt.bob.mts7.test.emulator.data.ValidGetApplicationRelatedData;
import no.entur.abt.bob.mts7.test.emulator.mtb.ValidGetMobileTicketBundle;
import no.entur.abt.bob.mts7.test.emulator.select.FileManagementDataSelectApplication;

/**
 * An MTS7 card with keys of its own: its certificate (MTB) is issued by a {@linkplain TestIssuer}, and it signs the challenge which it gets with its private
 * key, so that it is verified with any challenge, and by the trust chain when the verifier has the key of the issuer. The other {@linkplain SimulatedCard}s
 * replay the responses of a recording, and so only work for the challenge of that recording.
 * <p>
 * The card has a {@linkplain CardCommandHandler handler} for each of the commands which a reader sends: {@linkplain SelectApplication},
 * {@linkplain GetApplicationRelatedData}, {@linkplain GetMobileTicketBundle} and {@linkplain InternalAuthenticate}. By default each of them does what a valid
 * card does. A card which sabotages the reading has another implementation of a handler, and so has a card which is cloned, as that shows in how it signs.
 * <p>
 * What is wrong with the certificate is not a handler, but an option of the builder:
 * <ul>
 * <li>forged: a certificate which the issuer did not sign ({@linkplain Builder#withSigner(TestIssuer)}), or which was changed after it was signed
 * ({@linkplain Builder#withMtb(UnaryOperator)}),</li>
 * <li>not as specified, but signed by the issuer: {@linkplain Builder#withHeader(Consumer)} and {@linkplain Builder#withHeaderReplacement(String, String)},
 * which change the certificate before it is signed.</li>
 * </ul>
 * Everything can be combined.
 */

public class EmulatedCard extends SimulatedCard {

	/** The message of the {@linkplain IOException} which the reader gets from a card which does not respond. */
	public static final String LOST_MESSAGE = "Tag was lost";

	// the longest command which a reader sends is INTERNAL AUTHENTICATE, far below this
	private static final int MAXIMUM_COMMAND_APDU_LENGTH = 261;
	private static final int MAXIMUM_SHORT_RESPONSE_DATA_LENGTH = 256;

	private static final byte[] APPLICATION_IDENTIFIER_PREFIX = { (byte) 0xA0, 0x00, 0x00, 0x07, (byte) 0x81, 0x01 };

	public static Builder newBuilder(TestIssuer issuer) {
		return new Builder(issuer);
	}

	public static class Builder {

		private final TestIssuer issuer;
		private TestIssuer signer;
		private KeyPair keyPair;

		private int participantId = 10;
		private long serial = 1;
		private int signatureCounter = 0;
		private boolean extendedLength = true;
		private int maximumResponseLength = 1024;

		private final List<Consumer<IssuerSignatureProtectedHeader>> headers = new ArrayList<>();
		private final List<UnaryOperator<byte[]>> encodedHeaders = new ArrayList<>();
		private final List<UnaryOperator<byte[]>> mtbs = new ArrayList<>();

		// each card gets handlers of its own, as a handler may keep track of what it has been asked
		private Function<EmulatedCard, ? extends SelectApplication> selectApplication = FileManagementDataSelectApplication::new;
		private Function<EmulatedCard, ? extends GetApplicationRelatedData> getApplicationRelatedData = ValidGetApplicationRelatedData::new;
		private Function<EmulatedCard, ? extends GetMobileTicketBundle> getMobileTicketBundle = ValidGetMobileTicketBundle::new;
		private Function<EmulatedCard, ? extends InternalAuthenticate> internalAuthenticate = SigningInternalAuthenticate::new;

		Builder(TestIssuer issuer) {
			this.issuer = issuer;
			this.signer = issuer;
		}

		/**
		 * @param selectApplication creates what the card does when the application is selected; by default it returns the File Management Data
		 * @return this builder
		 */

		public Builder withSelectApplication(Function<EmulatedCard, ? extends SelectApplication> selectApplication) {
			this.selectApplication = selectApplication;
			return this;
		}

		/**
		 * @param getApplicationRelatedData creates what the card does when it is asked for its application-related data (6E); by default it returns it
		 * @return this builder
		 */

		public Builder withGetApplicationRelatedData(Function<EmulatedCard, ? extends GetApplicationRelatedData> getApplicationRelatedData) {
			this.getApplicationRelatedData = getApplicationRelatedData;
			return this;
		}

		/**
		 * @param getMobileTicketBundle creates what the card does when it is asked for its MTB; by default it returns it
		 * @return this builder
		 */

		public Builder withGetMobileTicketBundle(Function<EmulatedCard, ? extends GetMobileTicketBundle> getMobileTicketBundle) {
			this.getMobileTicketBundle = getMobileTicketBundle;
			return this;
		}

		/**
		 * @param internalAuthenticate creates what the card does when it is asked to sign a challenge; by default it signs it with its private key
		 * @return this builder
		 */

		public Builder withInternalAuthenticate(Function<EmulatedCard, ? extends InternalAuthenticate> internalAuthenticate) {
			this.internalAuthenticate = internalAuthenticate;
			return this;
		}

		/**
		 * @param keyPair the key pair of the card (EC on P-256 or RSA of 2048 bits, for a card which is valid); by default a new EC key pair
		 * @return this builder
		 */

		public Builder withKeyPair(KeyPair keyPair) {
			this.keyPair = keyPair;
			return this;
		}

		/**
		 * @param participantId the participant identifier in the application identifier (two bytes)
		 * @return this builder
		 */

		public Builder withParticipantId(int participantId) {
			this.participantId = participantId;
			return this;
		}

		/**
		 * @param serial the serial in the application identifier (seven bytes)
		 * @return this builder
		 */

		public Builder withSerial(long serial) {
			this.serial = serial;
			return this;
		}

		/**
		 * @param signatureCounter the digital signature counter before the first signature (three bytes); it counts up for each signature
		 * @return this builder
		 */

		public Builder withSignatureCounter(int signatureCounter) {
			this.signatureCounter = signatureCounter;
			return this;
		}

		/**
		 * @param extendedLength whether extended length APDUs are supported (the default); if not, they are rejected with 6700
		 * @return this builder
		 */

		public Builder withExtendedLength(boolean extendedLength) {
			this.extendedLength = extendedLength;
			return this;
		}

		/**
		 * @param maximumResponseLength the maximum number of bytes of the MTB in each response; the rest is returned with response chaining
		 * @return this builder
		 */

		public Builder withMaximumResponseLength(int maximumResponseLength) {
			this.maximumResponseLength = maximumResponseLength;
			return this;
		}

		/**
		 * Forged: the certificate is signed by someone else than the issuer which it names, for example {@linkplain TestIssuer#impostor()}.
		 *
		 * @param signer who signs the certificate
		 * @return this builder
		 */

		public Builder withSigner(TestIssuer signer) {
			this.signer = signer;
			return this;
		}

		/**
		 * Change the Issuer Signature Protected Header before it is signed, to something which {@linkplain MobileTicketBundleWriter} accepts, such as another
		 * issuer or key id. The issuer signature is valid.
		 *
		 * @param header changes the header
		 * @return this builder
		 */

		public Builder withHeader(Consumer<IssuerSignatureProtectedHeader> header) {
			headers.add(header);
			return this;
		}

		/**
		 * Change the encoded Issuer Signature Protected Header before it is signed, for a header which is not as in the specification. The issuer signature
		 * is valid.
		 *
		 * @param encodedHeader changes the CBOR encoded header
		 * @return this builder
		 */

		public Builder withEncodedHeader(UnaryOperator<byte[]> encodedHeader) {
			encodedHeaders.add(encodedHeader);
			return this;
		}

		/**
		 * Replace a text in the encoded Issuer Signature Protected Header before it is signed, for example <code>ES256</code> by <code>HS256</code>. The
		 * texts must have the same length, so that the header is still well-formed. The issuer signature is valid.
		 *
		 * @param text        the text, which must occur exactly once
		 * @param replacement the replacement
		 * @return this builder
		 */

		public Builder withHeaderReplacement(String text, String replacement) {
			return withEncodedHeader(encoded -> replace(encoded, text.getBytes(StandardCharsets.UTF_8), replacement.getBytes(StandardCharsets.UTF_8)));
		}

		/**
		 * Change the MTB after it was signed: the issuer signature is no longer valid, if what it covers is changed.
		 *
		 * @param mtb changes the CBOR encoded MTB
		 * @return this builder
		 */

		public Builder withMtb(UnaryOperator<byte[]> mtb) {
			mtbs.add(mtb);
			return this;
		}

		public EmulatedCard build() {
			KeyPair keyPair = this.keyPair != null ? this.keyPair : TestIssuer.generateEcKeyPair();

			MobileTicketBundleWriter writer = new MobileTicketBundleWriter();

			IssuerSignatureProtectedHeader header = new IssuerSignatureProtectedHeader();
			header.setAlg(signer.getAlgorithm());
			header.setIid(Long.toString(issuer.getIssuerId()));
			header.setKid(issuer.getKeyId());
			header.setMiv("1");
			header.setTpk(toTokenPublicKey(keyPair));
			for (Consumer<IssuerSignatureProtectedHeader> change : headers) {
				change.accept(header);
			}

			byte[] encodedHeader = writer.writeIssuerSignatureProtectedHeader(header);
			for (UnaryOperator<byte[]> change : encodedHeaders) {
				encodedHeader = change.apply(encodedHeader);
			}

			// an ID MTB: the header and an empty Ticket Bundle
			byte[][] signedElements = { encodedHeader, MobileTicketBundleWriter.emptyTicketBundle() };
			byte[] signature = signer.sign(writer.writeSignedData(signedElements));

			byte[] mtb = writer.write(new MobileTicketBundle(signedElements, signature, header));
			for (UnaryOperator<byte[]> change : mtbs) {
				mtb = change.apply(mtb);
			}

			return new EmulatedCard(this, keyPair, mtb);
		}
	}

	static TokenPublicKey toTokenPublicKey(KeyPair keyPair) {
		TokenPublicKey tpk = new TokenPublicKey();
		if (keyPair.getPublic() instanceof ECPublicKey) {
			ECPublicKey key = (ECPublicKey) keyPair.getPublic();
			tpk.setKty("EC");
			tpk.setCrv("P-256");
			tpk.setX(TestIssuer.toBase64Url(key.getW().getAffineX(), 32));
			tpk.setY(TestIssuer.toBase64Url(key.getW().getAffineY(), 32));
		} else {
			RSAPublicKey key = (RSAPublicKey) keyPair.getPublic();
			tpk.setKty("RSA");
			tpk.setN(TestIssuer.toBase64Url(key.getModulus(), 0));
			tpk.setE(TestIssuer.toBase64Url(key.getPublicExponent(), 0));
		}
		return tpk;
	}

	static byte[] replace(byte[] data, byte[] text, byte[] replacement) {
		if (text.length != replacement.length) {
			throw new IllegalArgumentException("Expected a replacement of " + text.length + " bytes");
		}
		int found = -1;
		for (int i = 0; i + text.length <= data.length; i++) {
			if (Arrays.equals(Arrays.copyOfRange(data, i, i + text.length), text)) {
				if (found != -1) {
					throw new IllegalArgumentException("Text occurs more than once");
				}
				found = i;
			}
		}
		if (found == -1) {
			throw new IllegalArgumentException("Text not found");
		}
		byte[] result = data.clone();
		System.arraycopy(replacement, 0, result, found, replacement.length);
		return result;
	}

	/**
	 * @param tag   a tag of one byte
	 * @param value a value of at most 127 bytes
	 * @return the TLV coded data object
	 */

	public static byte[] tlv(int tag, byte[] value) {
		if (value.length > 0x7F) {
			throw new IllegalArgumentException("Expected a value of at most 127 bytes");
		}
		return concatenate(new byte[] { (byte) tag, (byte) value.length }, value);
	}

	private static byte[] concatenate(byte[]... parts) {
		ByteArrayOutputStream out = new ByteArrayOutputStream();
		for (byte[] part : parts) {
			out.write(part, 0, part.length);
		}
		return out.toByteArray();
	}

	private final KeyPair keyPair;
	private final byte[] mtb;
	private final boolean extendedLength;
	private final int maximumResponseLength;
	private final byte[] applicationIdentifier;

	private final SelectApplication selectApplication;
	private final GetApplicationRelatedData getApplicationRelatedData;
	private final GetMobileTicketBundle getMobileTicketBundle;
	private final InternalAuthenticate internalAuthenticate;

	// the handler of the last command which was not GET RESPONSE
	private CardCommandHandler handler;

	private int signatureCounter;

	protected EmulatedCard(Builder builder, KeyPair keyPair, byte[] mtb) {
		// the simulated card is not asked: the handlers answer every command
		super(null, builder.extendedLength, builder.maximumResponseLength, mtb, null);

		this.keyPair = keyPair;
		this.mtb = mtb;
		this.extendedLength = builder.extendedLength;
		this.maximumResponseLength = builder.maximumResponseLength;
		this.signatureCounter = builder.signatureCounter;

		// MTS7 section 3.1.2: the AID, the version, the participant identifier and the serial
		ByteArrayOutputStream aid = new ByteArrayOutputStream();
		aid.write(APPLICATION_IDENTIFIER_PREFIX, 0, APPLICATION_IDENTIFIER_PREFIX.length);
		aid.write(0x01);
		aid.write(builder.participantId >>> 8);
		aid.write(builder.participantId);
		for (int shift = 48; shift >= 0; shift -= 8) {
			aid.write((int) (builder.serial >>> shift));
		}
		this.applicationIdentifier = aid.toByteArray();

		// last, as the handlers may ask the card
		this.selectApplication = builder.selectApplication.apply(this);
		this.getApplicationRelatedData = builder.getApplicationRelatedData.apply(this);
		this.getMobileTicketBundle = builder.getMobileTicketBundle.apply(this);
		this.internalAuthenticate = builder.internalAuthenticate.apply(this);
	}

	@Override
	public byte[] transceive(byte[] command) throws IOException {
		getCommands().add(command);

		if (isExtendedLength(command) && !extendedLength) {
			return StatusWords.WRONG_LENGTH;
		}

		int ins = command.length > 1 ? command[1] & 0xFF : -1;
		switch (ins) {
		case 0xA4:
			handler = selectApplication;
			break;
		case 0xCA: // get data: of the application-related data (6E), or of the MTB
			handler = command.length > 3 && command[2] == 0x00 && (command[3] & 0xFF) == 0x6E ? getApplicationRelatedData : getMobileTicketBundle;
			break;
		case 0xCC: // get next data
			handler = getMobileTicketBundle;
			break;
		case 0x88:
			handler = internalAuthenticate;
			break;
		case 0xC0: // get response: of the handler which it follows
			return handler != null ? handler.getResponse(command) : StatusWords.INSTRUCTION_NOT_SUPPORTED;
		default:
			return StatusWords.INSTRUCTION_NOT_SUPPORTED;
		}
		return handler.command(command);
	}

	/**
	 * @return the TLV coded application-related data (6E): the application identifier, the signature counter, the lifecycle status and the maximum APDU
	 *         lengths
	 */

	public byte[] getApplicationRelatedData() {
		byte[] counter = { (byte) (signatureCounter >>> 16), (byte) (signatureCounter >>> 8), (byte) signatureCounter };

		// the extended length information (7F66): the maximum lengths of a command APDU and of a response APDU
		int command = MAXIMUM_COMMAND_APDU_LENGTH;
		int response = getMaximumResponseApduLength();
		byte[] lengths = { 0x7F, 0x66, 0x08, 0x02, 0x02, (byte) (command >>> 8), (byte) command, 0x02, 0x02, (byte) (response >>> 8), (byte) response };

		return tlv(0x6E, concatenate(tlv(0x4F, applicationIdentifier), tlv(0x7A, tlv(0x93, counter)), tlv(0x8A, new byte[] { 0x00 }), lengths));
	}

	/**
	 * The maximum length of a response APDU, which the card says in its application-related data. The data of a response of the valid handlers is at most a
	 * part of the MTB, of the {@linkplain #getMaximumResponseLength() maximum response length}, or 256 bytes, if less: that is what a short Le can ask for,
	 * and the length of the longest signature (RSA). A card without extended length returns at most 256 bytes of data.
	 *
	 * @return the maximum number of bytes of a response, with its status word
	 */

	public int getMaximumResponseApduLength() {
		int data = extendedLength ? Math.max(maximumResponseLength, MAXIMUM_SHORT_RESPONSE_DATA_LENGTH) : MAXIMUM_SHORT_RESPONSE_DATA_LENGTH;

		return data + StatusWords.SUCCESS.length;
	}

	/**
	 * @return the CBOR encoded MTB of the card
	 */

	public byte[] getMobileTicketBundle() {
		return mtb.clone();
	}

	/**
	 * @return the maximum number of bytes of the MTB in each response
	 */

	public int getMaximumResponseLength() {
		return maximumResponseLength;
	}

	/**
	 * @return the private key of the card, for the public key in its certificate
	 */

	public PrivateKey getPrivateKey() {
		return keyPair.getPrivate();
	}

	/**
	 * @return whether the key pair of the card is EC, and not RSA
	 */

	public boolean isEc() {
		return keyPair.getPublic() instanceof ECPublicKey;
	}

	/**
	 * Count up the digital signature counter, as the card has made a signature.
	 */

	public void countSignature() {
		signatureCounter++;
	}

	public int getSignatureCounter() {
		return signatureCounter;
	}
}
