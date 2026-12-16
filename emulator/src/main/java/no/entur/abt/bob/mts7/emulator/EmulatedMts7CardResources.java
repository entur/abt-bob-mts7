package no.entur.abt.bob.mts7.emulator;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.util.Arrays;

import no.entur.abt.bob.mts7.mtb.CborArrayLengthEncoding;
import no.entur.abt.bob.mts7.mtb.IssuerSignatureProtectedHeader;
import no.entur.abt.bob.mts7.mtb.MobileTicketBundle;
import no.entur.abt.bob.mts7.mtb.TokenPublicKey;

/**
 * What an {@linkplain EmulatedMts7Card} has, and what its {@linkplain CardCommandHandler handlers} share: its key pair, its certificate (MTB), which is issued by
 * a {@linkplain EmulatedMts7CardIssuer}, its application-related data, and how long its responses are. Build these first, and then the card with its handlers, which get
 * the resources they need.
 * <p>
 * By default the certificate is that of a valid card. The builder has options for a certificate which is wrong:
 * <ul>
 * <li>forged: signed by someone else than the issuer which it names ({@linkplain Builder#withSigner(EmulatedMts7CardIssuer)}),</li>
 * <li>from an issuer, or with a key, which the verifier has not heard of ({@linkplain Builder#withIssuerId(String)},
 * {@linkplain Builder#withKeyId(String)}),</li>
 * <li>not as specified, but signed by the issuer: any value for the algorithm of the issuer signature, the issuer id and the token public key
 * ({@linkplain Builder#withAlgorithm(String)}, {@linkplain Builder#withIssuerId(String)}, {@linkplain Builder#withKeyType(String)},
 * {@linkplain Builder#withCurve(String)}, {@linkplain Builder#withTokenPublicKey(TokenPublicKey)}), or none
 * ({@linkplain Builder#withoutAlgorithm()}, {@linkplain Builder#withoutTokenPublicKey()}).</li>
 * </ul>
 * And for what the issuer signature does not protect: another major version, or none ({@linkplain Builder#withMajorVersion(String)}), an element with a
 * longer length encoding than it needs ({@linkplain Builder#withLongerElementLengthEncoding()}), and an issuer signature which was changed
 * ({@linkplain Builder#withChangedIssuerSignature()}, {@linkplain Builder#withIssuerSignature(byte[])}). And for what the issuer signs: the elements joined
 * together, or the header only, which is not what MTS1 says, or the array with another length encoding, which is
 * ({@linkplain Builder#withArrayLengthEncoding(CborArrayLengthEncoding)}), and the maps in the signed elements with indefinite length
 * ({@linkplain Builder#withIndefiniteLengthMaps(boolean)}). For any other change after signing, have the card return other bytes than
 * {@linkplain #getMobileTicketBundle()}.
 */

public class EmulatedMts7CardResources {

	private static final byte[] APPLICATION_IDENTIFIER_PREFIX = { (byte) 0xA0, 0x00, 0x00, 0x07, (byte) 0x81, 0x01 };

	// the longest command which a reader sends is INTERNAL AUTHENTICATE, far below this
	private static final int MAXIMUM_COMMAND_APDU_LENGTH = 261;
	private static final int MAXIMUM_SHORT_RESPONSE_DATA_LENGTH = 256;

	public static Builder newBuilder(EmulatedMts7CardIssuer issuer) {
		return new Builder(issuer);
	}

	/**
	 * Builds the resources. {@linkplain EmulatedMts7Card#newBuilder(EmulatedMts7CardIssuer)} has the same options, for building a card in one chain.
	 */

	public static class Builder {

		private final EmulatedMts7CardIssuer issuer;
		private EmulatedMts7CardIssuer signer;
		private KeyPair keyPair;
		private String issuerId;
		private String keyId;
		private String notBefore;
		private String expires;
		private String algorithm;
		private boolean withoutAlgorithm;
		private TokenPublicKey tokenPublicKey;
		private boolean withoutTokenPublicKey;
		private SecureRandom random = new SecureRandom();
		private String majorVersion = MobileTicketBundle.MAJOR_VERSION;
		private boolean longerElementLengthEncoding;
		private boolean changedIssuerSignature;
		private byte[] issuerSignature;
		private boolean signedConcatenatedElements;
		private boolean signedHeaderOnly;
		private CborArrayLengthEncoding arrayLengthEncoding = CborArrayLengthEncoding.ONE_BYTE;
		private byte[] applicationIdentifier;
		private Integer lifecycleStatus = 0x00;
		private String keyType;
		private String curve;

		private int participantId;
		private long serial = 1;
		private int signatureCounter = 0;
		private boolean extendedLength = true;
		private int maximumResponseLength = 1024;
		private boolean leIgnored;
		private boolean remainingLength = true;
		private Integer maximumCommandApduLength;
		private Integer maximumResponseApduLength;
		private boolean lifecycleStatusFirst;
		private boolean lifecycleStatusLast;
		private boolean leAssumed;
		private boolean indefiniteLengthMaps;

		Builder(EmulatedMts7CardIssuer issuer) {
			this.issuer = issuer;
			this.signer = issuer;
			this.issuerId = Long.toString(issuer.getIssuerId());
			this.keyId = issuer.getKeyId();
			// a card is of the participant which issued it
			this.participantId = (int) issuer.getIssuerId();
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
		 * @param random where the key pair of the card, if none is given, and its signatures come from; see {@linkplain EmulatedMts7CardIssuer#random(long)} for a card
		 *               which is the same every time
		 * @return this builder
		 */

		public Builder withRandom(SecureRandom random) {
			this.random = random;
			return this;
		}

		/**
		 * Forged: the certificate is signed by someone else than the issuer which it names, for example {@linkplain EmulatedMts7CardIssuer#impostor()}.
		 *
		 * @param signer who signs the certificate
		 * @return this builder
		 */

		public Builder withSigner(EmulatedMts7CardIssuer signer) {
			this.signer = signer;
			return this;
		}

		/**
		 * @param issuerId the issuer id (iid) which the certificate names, by default that of the issuer, or null for a certificate without one. It need
		 *                 not be a number, as MTS1 specifies. The issuer signature is valid.
		 * @return this builder
		 */

		public Builder withIssuerId(String issuerId) {
			this.issuerId = issuerId;
			return this;
		}

		/**
		 * @param keyId the key id (kid) which the certificate names, by default that of the issuer, or null for a certificate without one; the issuer
		 *              signature is valid
		 * @return this builder
		 */

		public Builder withKeyId(String keyId) {
			this.keyId = keyId;
			return this;
		}

		/**
		 * @param notBefore from when the certificate is valid (nbf), for example <code>20230616T110236Z</code> (MTS8 section 2.2); by default the certificate does not say. It need
		 *                  not be a timestamp.
		 * @return this builder
		 */

		public Builder withNotBefore(String notBefore) {
			this.notBefore = notBefore;
			return this;
		}

		/**
		 * @param expires when the certificate expires (exp), for example <code>20301231T235959Z</code> (MTS8 section 2.2); by default the certificate does not say. It need not
		 *                be a timestamp.
		 * @return this builder
		 */

		public Builder withExpires(String expires) {
			this.expires = expires;
			return this;
		}

		/**
		 * @param algorithm the algorithm of the issuer signature (alg) which the certificate names, by default the one which it is signed with. It need not
		 *                  be one which MTS1 has. The issuer signature is valid.
		 * @return this builder
		 */

		public Builder withAlgorithm(String algorithm) {
			this.algorithm = algorithm;
			return this;
		}

		/**
		 * A certificate which does not name the algorithm of the issuer signature (alg), which MTS1 requires. The issuer signature is valid.
		 *
		 * @return this builder
		 */

		public Builder withoutAlgorithm() {
			this.withoutAlgorithm = true;
			return this;
		}

		/**
		 * A certificate without a token public key (tpk), so without the public key of the card. The issuer signature is valid.
		 *
		 * @return this builder
		 */

		public Builder withoutTokenPublicKey() {
			this.withoutTokenPublicKey = true;
			return this;
		}

		/**
		 * The major version (v) of the MTB. It is next to the Issuer Signed Ticket Bundle in the MTB Container, so the issuer signature does not cover it,
		 * and stays valid.
		 *
		 * @param majorVersion the major version, by default 1, or null for an MTB without one
		 * @return this builder
		 */

		public Builder withMajorVersion(String majorVersion) {
			this.majorVersion = majorVersion;
			return this;
		}

		/**
		 * An MTB where an element is encoded with a longer length than it needs, which is valid CBOR for the same content. The issuer signs the elements
		 * as they are encoded, so a verifier cannot tell what was signed. Anyone can encode an MTB like this, without the key of the issuer.
		 *
		 * @return this builder
		 */

		public Builder withLongerElementLengthEncoding() {
			this.longerElementLengthEncoding = true;
			return this;
		}

		/**
		 * Forged: the certificate was changed after it was signed. Here it is the issuer signature itself which is changed, by one bit.
		 *
		 * @return this builder
		 */

		public Builder withChangedIssuerSignature() {
			this.changedIssuerSignature = true;
			return this;
		}

		/**
		 * Forged: the certificate has an issuer signature which is given, for example garbage, or the issuer signature of another certificate (see
		 * {@linkplain EmulatedMts7CardResources#getIssuerSignature()}).
		 *
		 * @param issuerSignature the issuer signature
		 * @return this builder
		 */

		public Builder withIssuerSignature(byte[] issuerSignature) {
			this.issuerSignature = issuerSignature.clone();
			return this;
		}

		/**
		 * The issuer signs the elements joined together, and not the CBOR array of them, which is what MTS1 says it signs.
		 *
		 * @return this builder
		 */

		public Builder withIssuerSignatureOverConcatenatedElements() {
			this.signedConcatenatedElements = true;
			return this;
		}

		/**
		 * The issuer signs the header only, and not the Ticket Bundle.
		 *
		 * @return this builder
		 */

		public Builder withIssuerSignatureOverHeaderOnly() {
			this.signedHeaderOnly = true;
			return this;
		}

		/**
		 * How the length of the array of the Issuer Signed Ticket Bundle is encoded. The issuer signs the array without its signature in the same
		 * representation (MTS1 section 2.3), so the issuer signature is valid.
		 *
		 * @param arrayLengthEncoding the length encoding: by default in the first byte, which is the shortest
		 * @return this builder
		 */

		public Builder withArrayLengthEncoding(CborArrayLengthEncoding arrayLengthEncoding) {
			this.arrayLengthEncoding = arrayLengthEncoding;
			return this;
		}

		/**
		 * @param applicationIdentifier the application identifier (4F) in the application-related data, as it is, for one which is not as MTS7 specifies it:
		 *                              by default the AID, the version, the participant identifier and the serial (16 bytes)
		 * @return this builder
		 */

		public Builder withApplicationIdentifier(byte[] applicationIdentifier) {
			this.applicationIdentifier = applicationIdentifier;
			return this;
		}

		/**
		 * @param lifecycleStatus the lifecycle status byte (8A) in the application-related data, by default 0 (no information given), or null for none
		 * @return this builder
		 */

		public Builder withLifecycleStatus(Integer lifecycleStatus) {
			this.lifecycleStatus = lifecycleStatus;
			return this;
		}

		/**
		 * The token public key (tpk) of the certificate, by default that of the key pair of the card (see {@linkplain #toTokenPublicKey(KeyPair)}). It need
		 * not be as MTS1 and MTS7 specify it: any key type, curve and parameters. The issuer signature is valid.
		 *
		 * @param tokenPublicKey the token public key
		 * @return this builder
		 */

		public Builder withTokenPublicKey(TokenPublicKey tokenPublicKey) {
			this.tokenPublicKey = tokenPublicKey;
			return this;
		}

		/**
		 * @param keyType the key type (kty) of the token public key, by default that of the key pair of the card; it need not be one which MTS7 has
		 * @return this builder
		 */

		public Builder withKeyType(String keyType) {
			this.keyType = keyType;
			return this;
		}

		/**
		 * @param curve the curve (crv) of the token public key, by default that of the key pair of the card; it need not be one which MTS7 has
		 * @return this builder
		 */

		public Builder withCurve(String curve) {
			this.curve = curve;
			return this;
		}

		/**
		 * @param participantId the participant identifier in the application identifier (two bytes); by default the id of the issuer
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
		 * Le is the maximum number of bytes which a command expects in the response, and a response has at most that (ISO/IEC 7816-4, which MTS7 section 2.1
		 * requires the commands of). That is the default here for the MTB, the one response which is longer than a reader may ask for. A card on a reader
		 * did not look at Le: it returned 256 bytes of its MTB, and said that there is more (61xx), to GET NEXT DATA with an Le of 16, and without Le.
		 * <p>
		 * The other responses (select application, the application-related data and the signature) are returned whole whatever Le is, also without this, as
		 * that card did.
		 *
		 * @param leIgnored true if the card returns as much of the MTB as it does to an Le of 00, whatever Le a command has, and without Le: at most the
		 *                  maximum response length, and at most 256 bytes to a command in short length
		 * @return this builder
		 */

		public Builder withLeIgnored(boolean leIgnored) {
			this.leIgnored = leIgnored;
			return this;
		}

		/**
		 * A command without Le (ISO/IEC 7816-4 case 1 and 3, which a reader is not to send) expects no data in the response, and the default card returns
		 * none of the MTB to it, and says how many bytes are left (61xx, such as 61 F2 for an MTB of 242 bytes, or 61 00 for a card which does not say, see
		 * {@linkplain #withRemainingLength(boolean)}). A card on a reader answered such a command as one with an Le of 00: it returned as much
		 * of the MTB as it does to that, at most the maximum response length, and at most 256 bytes to a command in short length, and said how many bytes are
		 * left. It returned as much of the other responses (they are whole) as to any Le. A command with an Le is answered as before, so this is not
		 * {@linkplain #withLeIgnored(boolean)}.
		 *
		 * @param leAssumed true if the card answers a command without Le as one with an Le of 00
		 * @return this builder
		 */

		public Builder withLeAssumed(boolean leAssumed) {
			this.leAssumed = leAssumed;
			return this;
		}

		/**
		 * A card which answers as a card of Samtrafiken on a reader did (one card, with an EC key, ATR 3B 89 80 01 80 57 00 00 17 5F 96 B6 1D AA, in December
		 * 2026), where the default card is as MTS7 and ISO/IEC 7816-4 have it:
		 * <ul>
		 * <li>It accepts extended length for GET (NEXT) DATA and GET RESPONSE, but returns at most 256 bytes of data in a response, and the rest with response
		 * chaining, as {@linkplain #withMaximumResponseLength(int)} of 256. Its application-related data says so: a command of at most 261 bytes, and a
		 * response of at most 258.</li>
		 * <li>It does not look at Le, as {@linkplain #withLeIgnored(boolean)}.</li>
		 * </ul>
		 * In the rest it is as the default card: it says how many bytes of the MTB are left (61xx), and its application-related data has the lifecycle
		 * status 00 before the extended length information, as the card on the reader did, and its certificate is encoded as by default. It sets these too,
		 * which {@linkplain #asFidesmoCard()} and {@linkplain #asNorwayPrototype1Card()} set otherwise, so whichever of them comes last counts. Call it first,
		 * because it sets these options even when they were set before it.
		 * <p>
		 * What the card answers to what a reader is not to send is the same for every emulated card, and from the same card on a reader (see
		 * {@linkplain EmulatedMts7Card}). The key pair, the certificate and the serial are still those of the emulated card.
		 *
		 * @return this builder
		 */

		public Builder asSamtrafikenCard() {
			this.extendedLength = true;
			this.maximumResponseLength = 256;
			this.leIgnored = true;
			this.remainingLength = true;
			this.lifecycleStatus = 0x00;
			// the extended length information says what the card does: 261 and 258 bytes
			this.maximumCommandApduLength = null;
			this.maximumResponseApduLength = null;
			this.lifecycleStatusFirst = false;
			this.lifecycleStatusLast = false;
			this.leAssumed = false;
			this.arrayLengthEncoding = CborArrayLengthEncoding.ONE_BYTE;
			this.indefiniteLengthMaps = false;
			return this;
		}

		/**
		 * When a response has a part of the MTB only, the card says that there is more with 61xx, where xx is how many bytes are left (ISO/IEC 7816-4), or FF
		 * if more than that are. That is the default here. A card on a reader answered 61 00 whatever was left. This is for the parts of
		 * {@linkplain no.entur.abt.bob.mts7.emulator.mtb.GetMobileTicketBundleBuilder#inParts(int) in parts} too.
		 *
		 * @param remainingLength false if the card answers 61 00 when there is more of the MTB, without saying how many bytes are left
		 * @return this builder
		 */

		public Builder withRemainingLength(boolean remainingLength) {
			this.remainingLength = remainingLength;
			return this;
		}

		/**
		 * What the card says in the extended length information (7F66) of its application-related data. It need not be what the card does.
		 *
		 * @param maximumCommandApduLength  the maximum length of a command APDU, by default 261 (the longest command which the card gets is far below that)
		 * @param maximumResponseApduLength the maximum length of a response APDU, with its status word, by default the longest response which the card
		 *                                  returns (see {@linkplain EmulatedMts7CardResources#getMaximumResponseApduLength()})
		 * @return this builder
		 */

		public Builder withExtendedLengthInformation(int maximumCommandApduLength, int maximumResponseApduLength) {
			this.maximumCommandApduLength = maximumCommandApduLength;
			this.maximumResponseApduLength = maximumResponseApduLength;
			return this;
		}

		/**
		 * @param lifecycleStatusLast whether the lifecycle status (8A) comes after the extended length information (7F66) in the application-related data,
		 *                            and not before it (see {@linkplain ApplicationRelatedDataBuilder#withLifecycleStatusLast()}). If it is, it is not
		 *                            first (see {@linkplain #withLifecycleStatusFirst(boolean)})
		 * @return this builder
		 */

		public Builder withLifecycleStatusLast(boolean lifecycleStatusLast) {
			this.lifecycleStatusLast = lifecycleStatusLast;
			if (lifecycleStatusLast) {
				this.lifecycleStatusFirst = false;
			}
			return this;
		}

		/**
		 * @param lifecycleStatusFirst whether the lifecycle status (8A) comes right after the application identifier (4F) in the application-related data,
		 *                             before the signature counter (7A), and not after it (see
		 *                             {@linkplain ApplicationRelatedDataBuilder#withLifecycleStatusFirst()}). If it is, it is not last
		 * @return this builder
		 */

		public Builder withLifecycleStatusFirst(boolean lifecycleStatusFirst) {
			this.lifecycleStatusFirst = lifecycleStatusFirst;
			if (lifecycleStatusFirst) {
				this.lifecycleStatusLast = false;
			}
			return this;
		}

		/**
		 * The maps in the elements which the issuer signs (the Issuer Signature Protected Header, its token public key, and the empty Ticket Bundle) with
		 * indefinite length: a break after the last entry, and no number of entries. That is valid CBOR for the same content. The elements themselves are
		 * byte strings of definite length, and the issuer signs them as they are encoded, so the issuer signature is valid. The MTB Container has a definite
		 * length still.
		 *
		 * @param indefiniteLengthMaps whether the maps in the signed elements have indefinite length
		 * @return this builder
		 */

		public Builder withIndefiniteLengthMaps(boolean indefiniteLengthMaps) {
			this.indefiniteLengthMaps = indefiniteLengthMaps;
			return this;
		}

		/**
		 * A card which answers as a card of Fidesmo on a reader did (one card, with an EC key, ATR 3B 8A 80 01 00 31 C1 73 C8 40 00 00 90 00 90, in December
		 * 2026), where the default card is as MTS7 and ISO/IEC 7816-4 have it:
		 * <ul>
		 * <li>It does not support extended length: a command in extended length is answered with 6700, also SELECT before the application is selected, as
		 * {@linkplain #withExtendedLength(boolean)} of false. So it returns at most 256 bytes of data in a response, and the rest with response chaining, as
		 * {@linkplain #withMaximumResponseLength(int)} of 256. The card on the reader had an MTB of 232 bytes, which it returned whole, so how it returns a
		 * longer one is not known: here as much as Le asks for, as it did with a part.</li>
		 * <li>It returns no more of the MTB than Le asks for, as the default card does, but when there is more, it answers 61 00, whatever is left, as
		 * {@linkplain #withRemainingLength(boolean)} of false. To a command without Le, it returns none of the MTB, and 61 00.</li>
		 * <li>Its application-related data says that it is operational (lifecycle status 05, {@linkplain #withLifecycleStatus(Integer)}), that a command and
		 * a response are at most 256 bytes ({@linkplain #withExtendedLengthInformation(int, int)}), and has the lifecycle status last
		 * ({@linkplain #withLifecycleStatusLast(boolean)}). Both 256 seem to count bytes of data, and not the whole APDU, as a command in short length can be
		 * 261 bytes: a response of 256 bytes of data, of the MTB or the signature of an RSA key, is 258 bytes with its status word.</li>
		 * <li>Its certificate has an Issuer Signed Ticket Bundle of indefinite length ({@linkplain #withArrayLengthEncoding(CborArrayLengthEncoding)}), and
		 * maps of indefinite length in its signed elements ({@linkplain #withIndefiniteLengthMaps(boolean)}).</li>
		 * </ul>
		 * It sets what {@linkplain #asSamtrafikenCard()} and {@linkplain #asNorwayPrototype1Card()} set, too, so whichever of them comes last counts. Call it first,
		 * because it sets these options even when they were set before it.
		 * <p>
		 * What the card answers to what a reader is not to send is the same for every emulated card (see {@linkplain EmulatedMts7Card}). The card on the
		 * reader answered some of it otherwise: SELECT of a longer start of the application identifier, up to the whole of it, selected the application, and
		 * once it was selected, it answered SELECT of another name with 6D00, a command of another class with 6E00, GET DATA of another tag with 6A86, and
		 * GET RESPONSE with nothing left with 6D00. The key pair, the serial, and what the certificate says (the issuer, the key identifier and so on) are
		 * still those of the emulated card.
		 *
		 * @return this builder
		 */

		public Builder asFidesmoCard() {
			this.extendedLength = false;
			this.maximumResponseLength = 256;
			this.leIgnored = false;
			this.remainingLength = false;
			this.lifecycleStatus = 0x05;
			this.maximumCommandApduLength = 256;
			this.maximumResponseApduLength = 256;
			this.lifecycleStatusFirst = false;
			this.lifecycleStatusLast = true;
			this.leAssumed = false;
			this.arrayLengthEncoding = CborArrayLengthEncoding.INDEFINITE_LENGTH;
			this.indefiniteLengthMaps = true;
			return this;
		}

		/**
		 * A card which answers as the Norway prototype 1 card on a reader did (a card with an EC key, ATR 3B 85 80 01 80 73 C8 21 10 0E, which is listed as an NXP
		 * JCOP4 platform, in December 2026: as it was first issued, and a day later as it was issued again, with another serial and MTB. The two answered
		 * the same to all that they were tried with, the commands of a reader and what a reader is not to send, below, except where the answer depends on
		 * the length of the MTB), where the default card is as MTS7 and ISO/IEC 7816-4 have it:
		 * <ul>
		 * <li>It does not support extended length: a command in extended length is answered with 6700, also SELECT before the application is selected, as
		 * {@linkplain #withExtendedLength(boolean)} of false. So it returns at most 256 bytes of data in a response, and the rest with response chaining, as
		 * {@linkplain #withMaximumResponseLength(int)} of 256. The MTB of the card as it was issued again is 242 bytes, which come in one response.
		 * The MTB of the card as it was first issued was 259 bytes, with a not-before date: 256 and 61 03, and the 3 which were left to GET RESPONSE.</li>
		 * <li>It returns no more of the MTB than Le asks for, as the default card does, and says how many bytes are left (61xx, or FF if more than that
		 * are). To a command without Le it returns as much as to an Le of 00, as {@linkplain #withLeAssumed(boolean)}.</li>
		 * <li>Its application-related data says that it has no lifecycle information (lifecycle status 00, which is the default) right after the
		 * application identifier, and before the signature counter ({@linkplain #withLifecycleStatusFirst(boolean)}), and that a command and a response
		 * are at most 256 bytes ({@linkplain #withExtendedLengthInformation(int, int)}), as the card of Fidesmo says. Both 256 seem to count bytes of
		 * data, and not the whole APDU, as for that card: a response of 256 bytes of data is 258 bytes with its status word.</li>
		 * <li>Its certificate is encoded as by default: an array and maps of definite length, with neither a not-before date (nbf) nor an expiry (exp),
		 * as by default. The card as it was first issued had a not-before date ({@linkplain #withNotBefore(String)}), which makes the MTB 21 bytes longer.</li>
		 * </ul>
		 * It sets what {@linkplain #asSamtrafikenCard()} and {@linkplain #asFidesmoCard()} set, too, so whichever of them comes last counts. Call it first,
		 * because it sets these options even when they were set before it.
		 * <p>
		 * What the card answers to what a reader is not to send is the same for every emulated card (see {@linkplain EmulatedMts7Card}). The card on the
		 * reader answered some of it otherwise:
		 * <ul>
		 * <li>Before the application was selected, SELECT of a start of a name which is shorter than the provider (A0, A0 00 00) selected the Issuer Security
		 * Domain of the platform (6F 10 84 08 A0 00 00 01 51 00 00 00 A5 04 9F 65 01 FF), after which GET DATA of the application-related data was answered
		 * with 6A88. A longer start, up to the whole of the application identifier, selected the application, and a name which is longer than that was
		 * answered with 6A82, not with 6700.</li>
		 * <li>Once the application was selected, SELECT of another name, or of a short start of a name, was answered with 6D00, and what was selected still
		 * was. So was SELECT with P1 00. SELECT without a name was answered with 9000, and after it GET DATA of the application-related data was answered
		 * with 6A88. A command of the class 80 was answered as one of the class 00. GET DATA of another tag (such as 5A) was answered with 6A88, where the
		 * emulated card returns its MTB. GET RESPONSE with nothing left was answered with 6883, and with P1 or P2 which is not 00 with 6B00.</li>
		 * <li>INTERNAL AUTHENTICATE with a challenge which is not 32 bytes was answered with 6985 (the emulated card answers 6700), and with P1 or P2 which is
		 * not 00 with 6B00 (the emulated card signs). Each of them counted as a signature in the signature counter, which a rejection by the emulated card
		 * does not.</li>
		 * <li>It cut the application-related data and the signature at Le as well, with 61xx and GET RESPONSE for the rest, where the emulated card returns
		 * them whole, whatever Le is. SELECT was returned whole by that card too.</li>
		 * </ul>
		 * The key pair, the serial, and what the certificate says (the issuer, the key identifier and so on) are still those of the emulated card.
		 *
		 * @return this builder
		 */

		public Builder asNorwayPrototype1Card() {
			this.extendedLength = false;
			this.maximumResponseLength = 256;
			this.leIgnored = false;
			this.remainingLength = true;
			this.lifecycleStatus = 0x00;
			this.maximumCommandApduLength = 256;
			this.maximumResponseApduLength = 256;
			this.lifecycleStatusFirst = true;
			this.lifecycleStatusLast = false;
			this.leAssumed = true;
			this.arrayLengthEncoding = CborArrayLengthEncoding.ONE_BYTE;
			this.indefiniteLengthMaps = false;
			return this;
		}

		public EmulatedMts7CardResources build() {
			KeyPair keyPair = this.keyPair != null ? this.keyPair : EmulatedMts7CardIssuer.generateEcKeyPair(random);

			// the header is written as it is, also if it is not as specified
			UncheckedMobileTicketBundleWriter writer = new UncheckedMobileTicketBundleWriter(indefiniteLengthMaps);

			IssuerSignatureProtectedHeader header = new IssuerSignatureProtectedHeader();
			if (!withoutAlgorithm) {
				header.setAlg(algorithm != null ? algorithm : signer.getAlgorithm());
			}
			header.setIid(issuerId);
			header.setKid(keyId);
			header.setMiv("1");
			header.setNbf(notBefore);
			header.setExp(expires);
			TokenPublicKey tpk = tokenPublicKey != null ? tokenPublicKey : toTokenPublicKey(keyPair);
			if (keyType != null) {
				tpk.setKty(keyType);
			}
			if (curve != null) {
				tpk.setCrv(curve);
			}
			if (!withoutTokenPublicKey) {
				header.setTpk(tpk);
			}

			byte[] encodedHeader = writer.writeIssuerSignatureProtectedHeader(header);

			// an ID MTB: the header and an empty Ticket Bundle
			byte[][] signedElements = { encodedHeader, writer.writeEmptyTicketBundle() };

			// What the issuer signs is encoded here, and not by the library: the array of the signed elements, in the representation of the array of
			// the Issuer Signed Ticket Bundle (MTS1 section 2.3), with the shortest encoding of each element.
			byte[] signedData;
			if (signedConcatenatedElements) {
				signedData = concatenate(signedElements);
			} else if (signedHeaderOnly) {
				signedData = UncheckedMobileTicketBundleWriter.writeArray(new byte[][] { encodedHeader }, arrayLengthEncoding, -1);
			} else {
				signedData = UncheckedMobileTicketBundleWriter.writeArray(signedElements, arrayLengthEncoding, -1);
			}
			byte[] signature = issuerSignature != null ? issuerSignature.clone() : signer.sign(signedData);

			if (changedIssuerSignature) {
				signature[signature.length - 1] ^= 0x01;
			}

			// the Ticket Bundle is the second element
			byte[] array = UncheckedMobileTicketBundleWriter.writeArray(new byte[][] { signedElements[0], signedElements[1], signature },
					arrayLengthEncoding, longerElementLengthEncoding ? 1 : -1);
			byte[] mtb = writer.writeContainer(majorVersion, array);

			return new EmulatedMts7CardResources(this, keyPair, mtb, signature);
		}
	}

	/**
	 * @param keyPair a key pair, EC or RSA
	 * @return its public key as a token public key (a JWK), as in the certificate of a card with this key pair
	 */

	public static TokenPublicKey toTokenPublicKey(KeyPair keyPair) {
		TokenPublicKey tpk = new TokenPublicKey();
		if (keyPair.getPublic() instanceof ECPublicKey) {
			ECPublicKey key = (ECPublicKey) keyPair.getPublic();
			tpk.setKty("EC");
			tpk.setCrv("P-256");
			tpk.setX(EmulatedMts7CardIssuer.toBase64Url(key.getW().getAffineX(), 32));
			tpk.setY(EmulatedMts7CardIssuer.toBase64Url(key.getW().getAffineY(), 32));
		} else {
			RSAPublicKey key = (RSAPublicKey) keyPair.getPublic();
			tpk.setKty("RSA");
			tpk.setN(EmulatedMts7CardIssuer.toBase64Url(key.getModulus(), 0));
			tpk.setE(EmulatedMts7CardIssuer.toBase64Url(key.getPublicExponent(), 0));
		}
		return tpk;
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
	private final byte[] issuerSignature;
	private final boolean extendedLength;
	private final int maximumResponseLength;
	private final boolean leIgnored;
	private final boolean remainingLength;
	private final Integer maximumCommandApduLength;
	private final Integer maximumResponseApduLength;
	private final boolean lifecycleStatusFirst;
	private final boolean lifecycleStatusLast;
	private final boolean leAssumed;
	private final byte[] applicationIdentifier;
	private final int participantId;
	private final long serial;
	private final Integer lifecycleStatus;
	private final SecureRandom random;

	private int signatureCounter;

	protected EmulatedMts7CardResources(Builder builder, KeyPair keyPair, byte[] mtb, byte[] issuerSignature) {
		this.keyPair = keyPair;
		this.mtb = mtb;
		this.issuerSignature = issuerSignature;
		this.extendedLength = builder.extendedLength;
		this.maximumResponseLength = builder.maximumResponseLength;
		this.leIgnored = builder.leIgnored;
		this.remainingLength = builder.remainingLength;
		this.maximumCommandApduLength = builder.maximumCommandApduLength;
		this.maximumResponseApduLength = builder.maximumResponseApduLength;
		this.lifecycleStatusFirst = builder.lifecycleStatusFirst;
		this.lifecycleStatusLast = builder.lifecycleStatusLast;
		this.leAssumed = builder.leAssumed;
		this.signatureCounter = builder.signatureCounter;
		this.lifecycleStatus = builder.lifecycleStatus;
		this.participantId = builder.participantId;
		this.serial = builder.serial;
		this.random = builder.random;

		// MTS7 section 3.1.2: the AID, the version, the participant identifier and the serial
		ByteArrayOutputStream aid = new ByteArrayOutputStream();
		aid.write(APPLICATION_IDENTIFIER_PREFIX, 0, APPLICATION_IDENTIFIER_PREFIX.length);
		aid.write(0x01);
		aid.write(builder.participantId >>> 8);
		aid.write(builder.participantId);
		for (int shift = 48; shift >= 0; shift -= 8) {
			aid.write((int) (builder.serial >>> shift));
		}
		this.applicationIdentifier = builder.applicationIdentifier != null ? builder.applicationIdentifier.clone() : aid.toByteArray();
	}

	/**
	 * @return the TLV coded application-related data (6E): the application identifier, the signature counter, the lifecycle status and the maximum APDU
	 *         lengths
	 */

	public byte[] getApplicationRelatedData() {
		ApplicationRelatedDataBuilder builder = new ApplicationRelatedDataBuilder()
				.withApplicationIdentifier(applicationIdentifier)
				.withSignatureCounter(signatureCounter)
				.withExtendedLengthInformation(maximumCommandApduLength != null ? maximumCommandApduLength : MAXIMUM_COMMAND_APDU_LENGTH,
						getMaximumResponseApduLength());
		if (lifecycleStatus != null) {
			builder.withLifecycleStatus(lifecycleStatus);
		}
		if (lifecycleStatusFirst) {
			builder.withLifecycleStatusFirst();
		}
		if (lifecycleStatusLast) {
			builder.withLifecycleStatusLast();
		}
		return builder.build();
	}

	/**
	 * The maximum length of a response APDU, which the card says in its application-related data: the one which it was built with
	 * ({@linkplain Builder#withExtendedLengthInformation(int, int)}), or by default the longest response of the valid handlers. The data of such a response
	 * is at most a part of the MTB, of the {@linkplain #getMaximumResponseLength() maximum response length}, or 256 bytes, if less: that is what a short Le
	 * can ask for, and the length of the longest signature (RSA). A card without extended length returns at most 256 bytes of data.
	 *
	 * @return the maximum number of bytes of a response, with its status word
	 */

	public int getMaximumResponseApduLength() {
		if (maximumResponseApduLength != null) {
			return maximumResponseApduLength;
		}
		int data = extendedLength ? Math.max(maximumResponseLength, MAXIMUM_SHORT_RESPONSE_DATA_LENGTH) : MAXIMUM_SHORT_RESPONSE_DATA_LENGTH;

		return data + StatusWords.SUCCESS.length;
	}

	/**
	 * @return the participant identifier in the application identifier, which a verifier reads from a card with the default application identifier
	 */

	public int getParticipantId() {
		return participantId;
	}

	/**
	 * @return the serial in the application identifier (seven bytes), which a verifier reads from a card with the default application identifier
	 */

	public byte[] getSerial() {
		byte[] result = new byte[7];
		for (int i = 0; i < result.length; i++) {
			result[i] = (byte) (serial >>> (8 * (result.length - 1 - i)));
		}
		return result;
	}

	/**
	 * The thumbprint of the public key of the card, which a verifier works out from a valid certificate: the first half of the SHA-256 digest of the
	 * required parameters of the JWK, in lexicographic order (RFC 7638). It is worked out here on its own, not with the library.
	 *
	 * @return the thumbprint (16 bytes)
	 */

	public byte[] getThumbprint() {
		TokenPublicKey tpk = toTokenPublicKey(keyPair);
		String json;
		if (isEc()) {
			json = "{\"crv\":\"" + tpk.getCrv() + "\",\"kty\":\"" + tpk.getKty() + "\",\"x\":\"" + tpk.getX() + "\",\"y\":\"" + tpk.getY() + "\"}";
		} else {
			json = "{\"e\":\"" + tpk.getE() + "\",\"kty\":\"" + tpk.getKty() + "\",\"n\":\"" + tpk.getN() + "\"}";
		}
		try {
			byte[] digest = MessageDigest.getInstance("SHA-256").digest(json.getBytes(StandardCharsets.UTF_8));

			return Arrays.copyOf(digest, digest.length / 2);
		} catch (NoSuchAlgorithmException e) {
			throw new IllegalStateException(e);
		}
	}

	/**
	 * @return the CBOR encoded MTB of the card, as it was signed
	 */

	public byte[] getMobileTicketBundle() {
		return mtb.clone();
	}

	/**
	 * @return the issuer signature of the certificate
	 */

	public byte[] getIssuerSignature() {
		return issuerSignature.clone();
	}

	/**
	 * @return whether extended length APDUs are supported
	 */

	public boolean isExtendedLength() {
		return extendedLength;
	}

	/**
	 * @return the maximum number of bytes of the MTB in each response
	 */

	public int getMaximumResponseLength() {
		return maximumResponseLength;
	}

	/**
	 * @return whether the card returns as much of the MTB as it does to an Le of 00, whatever Le a command has
	 */

	public boolean isLeIgnored() {
		return leIgnored;
	}

	/**
	 * @return whether the card answers a command without Le as one with an Le of 00 (see {@linkplain Builder#withLeAssumed(boolean)})
	 */

	public boolean isLeAssumed() {
		return leAssumed;
	}

	/**
	 * @return whether the card says how many bytes of the MTB are left when there is more (61xx), or answers 61 00
	 */

	public boolean isRemainingLength() {
		return remainingLength;
	}

	/**
	 * @return the private key of the card, for the public key in its certificate
	 */

	public PrivateKey getPrivateKey() {
		return keyPair.getPrivate();
	}

	/**
	 * @return the length of a signature of the card: 64 bytes for an EC key (r and s), and 256 for an RSA key of 2048 bits
	 */

	public int getSignatureLength() {
		return isEc() ? 64 : 256;
	}

	/**
	 * @return where the signatures of the card come from
	 */

	public SecureRandom getRandom() {
		return random;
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
