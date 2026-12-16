package no.entur.abt.bob.mts7.emulator;

import java.io.IOException;
import java.security.KeyPair;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.List;
import java.util.Random;
import java.util.function.Consumer;

import no.entur.abt.bob.mts7.api.apdu.CommandAPDU;
import no.entur.abt.bob.mts7.api.exception.Mts7Exception;
import no.entur.abt.bob.mts7.emulator.authenticate.InternalAuthenticateBuilder;
import no.entur.abt.bob.mts7.emulator.data.GetApplicationRelatedDataBuilder;
import no.entur.abt.bob.mts7.emulator.mtb.GetMobileTicketBundleBuilder;
import no.entur.abt.bob.mts7.emulator.select.SelectApplicationBuilder;
import no.entur.abt.bob.mts7.mtb.CborArrayLengthEncoding;
import no.entur.abt.bob.mts7.mtb.TokenPublicKey;
import no.entur.abt.bob.mts7.simple.api.Mts7ApduExchanges;
import no.entur.abt.bob.mts7.simple.reader.Mts7ApduExchangesFactory;
import no.entur.abt.bob.mts7.simple.reader.Mts7Exchange;
import no.entur.abt.bob.mts7.test.nfc.Card;

/**
 * An MTS7 card with keys of its own: its certificate (MTB) is issued by a {@linkplain EmulatedMts7CardIssuer}, and it signs the challenge which it gets with its private
 * key, so that it is verified with any challenge, and by the trust chain when the verifier has the key of the issuer. A {@code SimulatedCard} of the test module replays the
 * responses of a recording, and so only works for the challenge of that recording.
 * <p>
 * A card is built in one chain: first what it has (its key pair, its certificate, and so on, which are its {@linkplain EmulatedMts7CardResources resources}), then
 * what it does for each of the commands which a reader sends. Each command has a {@linkplain CardCommandHandler handler}, with a builder of the known
 * implementations, which is given to a consumer:
 *
 * <pre>
 * EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
 * 		.withSerial(1234)
 * 		.withSelectApplication(select -&gt; select.empty())
 * 		.withInternalAuthenticate(authenticate -&gt; authenticate.cloned())
 * 		.build();
 * </pre>
 *
 * What is not chosen is what a valid card has and does. A card which sabotages the reading has another implementation of a handler, and so has a card which
 * is cloned, as that shows in how it signs. What is wrong with the certificate is among the resources.
 * <p>
 * A handler is created when it is chosen, from the resources of the card, so the resources come first, and whatever goes wrong in creating a handler is
 * thrown there. A handler may keep track of what it has been asked, so it is for one card: build one card with a builder.
 * <p>
 * The handlers are asked when a reader does as MTS7 says. For what a reader is not to do, the card answers as a card on a reader did (one card, of one
 * maker, in December 2026), whatever handlers it has:
 * <ul>
 * <li>SELECT by another name than the provider (A0 00 00 07 81), its application (.. 01) or that with its version (.. 01 01) is answered with 6A82. What
 * was selected still is. The whole application identifier is another name, too.</li>
 * <li>Without the application selected, GET DATA is answered with 6A88, and GET NEXT DATA, INTERNAL AUTHENTICATE and GET RESPONSE with 6E00.</li>
 * <li>The card has one MTB, so GET NEXT DATA after it is answered with 6A88, from when the card has started to return the MTB. SELECT, of anything, and
 * GET DATA of the MTB start over.</li>
 * <li>INTERNAL AUTHENTICATE with a challenge which is not 32 bytes is answered with 6700, and nothing is signed.</li>
 * <li>GET RESPONSE after a command which nothing is left of (SELECT of another name, GET NEXT DATA with no next) is answered with 6F00.</li>
 * </ul>
 * In one thing the card on the reader did not do as ISO/IEC 7816-4 has it, and the emulated card does: no more of the MTB is returned than the Le bytes
 * which the command expects. A card which returns as much as it does to an Le of 00, as that card did, is built with
 * {@linkplain Builder#withLeIgnored(boolean)}. The other responses are returned whole, whatever Le is.
 * {@linkplain Builder#asSamtrafikenCard()} is a card with the lengths of that card, too, and {@linkplain Builder#asFidesmoCard()} and
 * {@linkplain Builder#asNorwayPrototype1Card()} are cards which answer as a card of another maker did.
 */

public class EmulatedMts7Card implements Card, Mts7Exchange {

	/** The message of the {@linkplain IOException} which the reader gets from a card which does not respond. */
	public static final String LOST_MESSAGE = "Tag was lost";

	// the registered application provider identifier of Samtrafiken (five bytes), the application of MTS7, which a reader selects, and its version
	// (section 3.1.2)
	private static final byte[] APPLICATION = { (byte) 0xA0, 0x00, 0x00, 0x07, (byte) 0x81, 0x01, 0x01 };
	private static final int PROVIDER_LENGTH = 5;

	// the length of the challenge of INTERNAL AUTHENTICATE (section 4.1.3)
	private static final int CHALLENGE_LENGTH = 32;

	// the longest application identifier (ISO/IEC 7816-4)
	private static final int APPLICATION_IDENTIFIER_LENGTH = 16;

	/**
	 * A builder for a card whose certificate is issued by the issuer. By default it is a valid card.
	 *
	 * @param issuer the issuer
	 * @return the builder
	 */

	public static Builder newBuilder(EmulatedMts7CardIssuer issuer) {
		return new Builder(issuer);
	}

	/**
	 * A builder for a card with resources which are given, for example the same certificate as another card.
	 *
	 * @param resources the resources
	 * @return the builder, for choosing what the card does for each command
	 */

	public static HandlersBuilder newBuilder(EmulatedMts7CardResources resources) {
		return new HandlersBuilder(resources);
	}

	/**
	 * The first part of building a card: its resources (its key pair, its certificate, and so on), which is what the options here are for; see
	 * {@linkplain EmulatedMts7CardResources.Builder} for what each of them does. Choosing what the card does for a command ends this part, as a handler is created
	 * from the resources where it is chosen: the resources come first.
	 */

	public static class Builder {

		private final EmulatedMts7CardResources.Builder resources;

		Builder(EmulatedMts7CardIssuer issuer) {
			this.resources = EmulatedMts7CardResources.newBuilder(issuer);
		}

		/**
		 * @param keyPair the key pair of the card (EC on P-256 or RSA of 2048 bits, for a card which is valid); by default a new EC key pair
		 * @return this builder
		 */

		public Builder withKeyPair(KeyPair keyPair) {
			resources.withKeyPair(keyPair);
			return this;
		}

		/**
		 * @param random where the key pair of the card, if none is given, and its signatures come from; see {@linkplain EmulatedMts7CardIssuer#random(long)} for a card
		 *               which is the same every time
		 * @return this builder
		 */

		public Builder withRandom(SecureRandom random) {
			resources.withRandom(random);
			return this;
		}

		/**
		 * Forged: the certificate is signed by someone else than the issuer which it names, for example {@linkplain EmulatedMts7CardIssuer#impostor()}.
		 *
		 * @param signer who signs the certificate
		 * @return this builder
		 */

		public Builder withSigner(EmulatedMts7CardIssuer signer) {
			resources.withSigner(signer);
			return this;
		}

		/**
		 * @param issuerId the issuer id (iid) which the certificate names, by default that of the issuer, or null for a certificate without one. It need
		 *                 not be a number, as MTS1 specifies. The issuer signature is valid.
		 * @return this builder
		 */

		public Builder withIssuerId(String issuerId) {
			resources.withIssuerId(issuerId);
			return this;
		}

		/**
		 * @param keyId the key id (kid) which the certificate names, by default that of the issuer, or null for a certificate without one; the issuer
		 *              signature is valid
		 * @return this builder
		 */

		public Builder withKeyId(String keyId) {
			resources.withKeyId(keyId);
			return this;
		}

		/**
		 * @param notBefore from when the certificate is valid (nbf), for example <code>20230616T110236Z</code> (MTS8 section 2.2); by default the certificate does not say. It need
		 *                  not be a timestamp.
		 * @return this builder
		 */

		public Builder withNotBefore(String notBefore) {
			resources.withNotBefore(notBefore);
			return this;
		}

		/**
		 * @param expires when the certificate expires (exp), for example <code>20301231T235959Z</code> (MTS8 section 2.2); by default the certificate does not say. It need not
		 *                be a timestamp.
		 * @return this builder
		 */

		public Builder withExpires(String expires) {
			resources.withExpires(expires);
			return this;
		}

		/**
		 * @param algorithm the algorithm of the issuer signature (alg) which the certificate names, by default the one which it is signed with. It need not
		 *                  be one which MTS1 has. The issuer signature is valid.
		 * @return this builder
		 */

		public Builder withAlgorithm(String algorithm) {
			resources.withAlgorithm(algorithm);
			return this;
		}

		/**
		 * A certificate which does not name the algorithm of the issuer signature (alg), which MTS1 requires. The issuer signature is valid.
		 *
		 * @return this builder
		 */

		public Builder withoutAlgorithm() {
			resources.withoutAlgorithm();
			return this;
		}

		/**
		 * A certificate without a token public key (tpk), so without the public key of the card. The issuer signature is valid.
		 *
		 * @return this builder
		 */

		public Builder withoutTokenPublicKey() {
			resources.withoutTokenPublicKey();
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
			resources.withMajorVersion(majorVersion);
			return this;
		}

		/**
		 * An MTB where an element is encoded with a longer length than it needs, which is valid CBOR for the same content. The issuer signs the elements
		 * as they are encoded, so a verifier cannot tell what was signed. Anyone can encode an MTB like this, without the key of the issuer.
		 *
		 * @return this builder
		 */

		public Builder withLongerElementLengthEncoding() {
			resources.withLongerElementLengthEncoding();
			return this;
		}

		/**
		 * Forged: the certificate was changed after it was signed. Here it is the issuer signature itself which is changed, by one bit.
		 *
		 * @return this builder
		 */

		public Builder withChangedIssuerSignature() {
			resources.withChangedIssuerSignature();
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
			resources.withIssuerSignature(issuerSignature);
			return this;
		}

		/**
		 * The issuer signs the elements joined together, and not the CBOR array of them, which is what MTS1 says it signs.
		 *
		 * @return this builder
		 */

		public Builder withIssuerSignatureOverConcatenatedElements() {
			resources.withIssuerSignatureOverConcatenatedElements();
			return this;
		}

		/**
		 * The issuer signs the header only, and not the Ticket Bundle.
		 *
		 * @return this builder
		 */

		public Builder withIssuerSignatureOverHeaderOnly() {
			resources.withIssuerSignatureOverHeaderOnly();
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
			resources.withArrayLengthEncoding(arrayLengthEncoding);
			return this;
		}

		/**
		 * @param applicationIdentifier the application identifier (4F) in the application-related data, as it is, for one which is not as MTS7 specifies it:
		 *                              by default the AID, the version, the participant identifier and the serial (16 bytes)
		 * @return this builder
		 */

		public Builder withApplicationIdentifier(byte[] applicationIdentifier) {
			resources.withApplicationIdentifier(applicationIdentifier);
			return this;
		}

		/**
		 * @param lifecycleStatus the lifecycle status byte (8A) in the application-related data, by default 0 (no information given), or null for none
		 * @return this builder
		 */

		public Builder withLifecycleStatus(Integer lifecycleStatus) {
			resources.withLifecycleStatus(lifecycleStatus);
			return this;
		}

		/**
		 * The token public key (tpk) of the certificate, by default that of the key pair of the card (see {@linkplain EmulatedMts7CardResources#toTokenPublicKey(KeyPair)}). It need
		 * not be as MTS1 and MTS7 specify it: any key type, curve and parameters. The issuer signature is valid.
		 *
		 * @param tokenPublicKey the token public key
		 * @return this builder
		 */

		public Builder withTokenPublicKey(TokenPublicKey tokenPublicKey) {
			resources.withTokenPublicKey(tokenPublicKey);
			return this;
		}

		/**
		 * @param keyType the key type (kty) of the token public key, by default that of the key pair of the card; it need not be one which MTS7 has
		 * @return this builder
		 */

		public Builder withKeyType(String keyType) {
			resources.withKeyType(keyType);
			return this;
		}

		/**
		 * @param curve the curve (crv) of the token public key, by default that of the key pair of the card; it need not be one which MTS7 has
		 * @return this builder
		 */

		public Builder withCurve(String curve) {
			resources.withCurve(curve);
			return this;
		}

		/**
		 * @param participantId the participant identifier in the application identifier (two bytes); by default the id of the issuer
		 * @return this builder
		 */

		public Builder withParticipantId(int participantId) {
			resources.withParticipantId(participantId);
			return this;
		}

		/**
		 * @param serial the serial in the application identifier (seven bytes)
		 * @return this builder
		 */

		public Builder withSerial(long serial) {
			resources.withSerial(serial);
			return this;
		}

		/**
		 * @param signatureCounter the digital signature counter before the first signature (three bytes); it counts up for each signature
		 * @return this builder
		 */

		public Builder withSignatureCounter(int signatureCounter) {
			resources.withSignatureCounter(signatureCounter);
			return this;
		}

		/**
		 * @param extendedLength whether extended length APDUs are supported (the default); if not, they are rejected with 6700
		 * @return this builder
		 */

		public Builder withExtendedLength(boolean extendedLength) {
			resources.withExtendedLength(extendedLength);
			return this;
		}

		/**
		 * @param maximumResponseLength the maximum number of bytes of the MTB in each response; the rest is returned with response chaining
		 * @return this builder
		 */

		public Builder withMaximumResponseLength(int maximumResponseLength) {
			resources.withMaximumResponseLength(maximumResponseLength);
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
			resources.withLeIgnored(leIgnored);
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
			resources.withLeAssumed(leAssumed);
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
			resources.asSamtrafikenCard();
			return this;
		}

		/**
		 * When a response has a part of the MTB only, the card says that there is more with 61xx, where xx is how many bytes are left (ISO/IEC 7816-4), or FF
		 * if more than that are. That is the default here. A card on a reader answered 61 00 whatever was left. This is for the parts of
		 * {@linkplain GetMobileTicketBundleBuilder#inParts(int) in parts} too.
		 *
		 * @param remainingLength false if the card answers 61 00 when there is more of the MTB, without saying how many bytes are left
		 * @return this builder
		 */

		public Builder withRemainingLength(boolean remainingLength) {
			resources.withRemainingLength(remainingLength);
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
			resources.withExtendedLengthInformation(maximumCommandApduLength, maximumResponseApduLength);
			return this;
		}

		/**
		 * @param lifecycleStatusLast whether the lifecycle status (8A) comes after the extended length information (7F66) in the application-related data,
		 *                            and not before it (see {@linkplain ApplicationRelatedDataBuilder#withLifecycleStatusLast()}). If it is, it is not
		 *                            first (see {@linkplain #withLifecycleStatusFirst(boolean)})
		 * @return this builder
		 */

		public Builder withLifecycleStatusLast(boolean lifecycleStatusLast) {
			resources.withLifecycleStatusLast(lifecycleStatusLast);
			return this;
		}

		/**
		 * @param lifecycleStatusFirst whether the lifecycle status (8A) comes right after the application identifier (4F) in the application-related data,
		 *                             before the signature counter (7A), and not after it (see
		 *                             {@linkplain ApplicationRelatedDataBuilder#withLifecycleStatusFirst()}). If it is, it is not last
		 * @return this builder
		 */

		public Builder withLifecycleStatusFirst(boolean lifecycleStatusFirst) {
			resources.withLifecycleStatusFirst(lifecycleStatusFirst);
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
			resources.withIndefiniteLengthMaps(indefiniteLengthMaps);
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
			resources.asFidesmoCard();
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
			resources.asNorwayPrototype1Card();
			return this;
		}

		/**
		 * @param selectApplication chooses what the card does when the application is selected; by default it returns the File Management Data
		 * @return the builder for the rest of what the card does
		 */

		public HandlersBuilder withSelectApplication(Consumer<SelectApplicationBuilder> selectApplication) {
			return new HandlersBuilder(resources.build()).withSelectApplication(selectApplication);
		}

		/**
		 * @param getApplicationRelatedData chooses what the card does when it is asked for its application-related data (6E); by default it returns it
		 * @return the builder for the rest of what the card does
		 */

		public HandlersBuilder withGetApplicationRelatedData(Consumer<GetApplicationRelatedDataBuilder> getApplicationRelatedData) {
			return new HandlersBuilder(resources.build()).withGetApplicationRelatedData(getApplicationRelatedData);
		}

		/**
		 * @param getMobileTicketBundle chooses what the card does when it is asked for its MTB; by default it returns it
		 * @return the builder for the rest of what the card does
		 */

		public HandlersBuilder withGetMobileTicketBundle(Consumer<GetMobileTicketBundleBuilder> getMobileTicketBundle) {
			return new HandlersBuilder(resources.build()).withGetMobileTicketBundle(getMobileTicketBundle);
		}

		/**
		 * @param internalAuthenticate chooses what the card does when it is asked to sign a challenge; by default it signs it with its private key
		 * @return the builder for the rest of what the card does
		 */

		public HandlersBuilder withInternalAuthenticate(Consumer<InternalAuthenticateBuilder> internalAuthenticate) {
			return new HandlersBuilder(resources.build()).withInternalAuthenticate(internalAuthenticate);
		}

		/**
		 * @return a card which answers every command as a valid card does
		 */

		public EmulatedMts7Card build() {
			return new HandlersBuilder(resources.build()).build();
		}
	}

	/**
	 * The second part of building a card: what it does for each command which a reader sends. What is not chosen is what a valid card does.
	 */

	public static class HandlersBuilder {

		private final EmulatedMts7CardResources resources;

		private SelectApplication selectApplication;
		private GetApplicationRelatedData getApplicationRelatedData;
		private GetMobileTicketBundle getMobileTicketBundle;
		private InternalAuthenticate internalAuthenticate;

		// what was chosen, so that a copy of the card can choose the same, with handlers of its own
		private final List<Consumer<HandlersBuilder>> choices = new ArrayList<>();

		HandlersBuilder(EmulatedMts7CardResources resources) {
			this.resources = resources;
		}

		/**
		 * @param selectApplication chooses what the card does when the application is selected; by default it returns the File Management Data
		 * @return this builder
		 */

		public HandlersBuilder withSelectApplication(Consumer<SelectApplicationBuilder> selectApplication) {
			SelectApplicationBuilder builder = new SelectApplicationBuilder(resources);
			selectApplication.accept(builder);
			this.selectApplication = builder.build();
			choices.add(handlers -> handlers.withSelectApplication(selectApplication));
			return this;
		}

		/**
		 * @param getApplicationRelatedData chooses what the card does when it is asked for its application-related data (6E); by default it returns it
		 * @return this builder
		 */

		public HandlersBuilder withGetApplicationRelatedData(Consumer<GetApplicationRelatedDataBuilder> getApplicationRelatedData) {
			GetApplicationRelatedDataBuilder builder = new GetApplicationRelatedDataBuilder(resources);
			getApplicationRelatedData.accept(builder);
			this.getApplicationRelatedData = builder.build();
			choices.add(handlers -> handlers.withGetApplicationRelatedData(getApplicationRelatedData));
			return this;
		}

		/**
		 * @param getMobileTicketBundle chooses what the card does when it is asked for its MTB; by default it returns it
		 * @return this builder
		 */

		public HandlersBuilder withGetMobileTicketBundle(Consumer<GetMobileTicketBundleBuilder> getMobileTicketBundle) {
			GetMobileTicketBundleBuilder builder = new GetMobileTicketBundleBuilder(resources);
			getMobileTicketBundle.accept(builder);
			this.getMobileTicketBundle = builder.build();
			choices.add(handlers -> handlers.withGetMobileTicketBundle(getMobileTicketBundle));
			return this;
		}

		/**
		 * @param internalAuthenticate chooses what the card does when it is asked to sign a challenge; by default it signs it with its private key
		 * @return this builder
		 */

		public HandlersBuilder withInternalAuthenticate(Consumer<InternalAuthenticateBuilder> internalAuthenticate) {
			InternalAuthenticateBuilder builder = new InternalAuthenticateBuilder(resources);
			internalAuthenticate.accept(builder);
			this.internalAuthenticate = builder.build();
			choices.add(handlers -> handlers.withInternalAuthenticate(internalAuthenticate));
			return this;
		}

		/**
		 * @return the card. A handler may keep track of what it has been asked, so build one card with a builder.
		 */

		public EmulatedMts7Card build() {
			// what was not chosen is what a valid card does
			EmulatedMts7Card card = new EmulatedMts7Card(resources,
					selectApplication != null ? selectApplication : new SelectApplicationBuilder(resources).build(),
					getApplicationRelatedData != null ? getApplicationRelatedData : new GetApplicationRelatedDataBuilder(resources).build(),
					getMobileTicketBundle != null ? getMobileTicketBundle : new GetMobileTicketBundleBuilder(resources).build(),
					internalAuthenticate != null ? internalAuthenticate : new InternalAuthenticateBuilder(resources).build());
			card.choices = new ArrayList<>(choices);
			return card;
		}
	}

	private final EmulatedMts7CardResources resources;

	private final SelectApplication selectApplication;
	private final GetApplicationRelatedData getApplicationRelatedData;
	private final GetMobileTicketBundle getMobileTicketBundle;
	private final InternalAuthenticate internalAuthenticate;

	// the handler of the last command which was not GET RESPONSE
	private CardCommandHandler handler;

	// whether the application is selected, which it is from a SELECT of it: a SELECT of something which the card does not have changes nothing
	private boolean selected;

	// whether the MTB has been returned since the application was selected, or GET DATA started over: the card has one MTB, so there is no next
	private boolean mobileTicketBundleReturned;

	// whether the last response said that there is more of it (61xx), which GET RESPONSE gets
	private boolean more;

	private final List<byte[]> commands = new ArrayList<>();
	private final List<byte[]> responses = new ArrayList<>();

	// what was chosen for each command when the card was built; null for a card which was not built with a builder
	private List<Consumer<HandlersBuilder>> choices;

	protected EmulatedMts7Card(EmulatedMts7CardResources resources, SelectApplication selectApplication, GetApplicationRelatedData getApplicationRelatedData,
			GetMobileTicketBundle getMobileTicketBundle, InternalAuthenticate internalAuthenticate) {
		this.resources = resources;
		this.selectApplication = selectApplication;
		this.getApplicationRelatedData = getApplicationRelatedData;
		this.getMobileTicketBundle = getMobileTicketBundle;
		this.internalAuthenticate = internalAuthenticate;
	}

	@Override
	public byte[] transceive(byte[] command) throws IOException {
		commands.add(command);

		byte[] response = respond(command);
		responses.add(response);
		return response;
	}

	private byte[] respond(byte[] command) throws IOException {
		CommandAPDU apdu;
		try {
			apdu = new CommandAPDU(command);
		} catch (IllegalArgumentException e) {
			// shorter than a header, or with lengths which do not add up
			return StatusWords.WRONG_LENGTH;
		}
		if (apdu.isExtendedLength() && !resources.isExtendedLength()) {
			return StatusWords.WRONG_LENGTH;
		}

		// what the card does when it is asked for something which a reader does not ask for is what a card on a reader did (see the class documentation)
		if (selected && apdu.getCLA() != 0x00) {
			// the application has its commands in the interindustry class only. Before it is selected, the class is not looked at
			handler = null;
			return StatusWords.INSTRUCTION_NOT_SUPPORTED;
		}
		int ins = command.length > 1 ? command[1] & 0xFF : -1;
		if (ins != 0xC0) {
			// another command: what was left of the response to the last one is gone
			more = false;
		}
		switch (ins) {
		case 0xA4:
			// whether the application is found or not, there is no response to get the rest of, and the MTB is the next again
			handler = null;
			mobileTicketBundleReturned = false;
			if (apdu.getNc() > APPLICATION_IDENTIFIER_LENGTH) {
				// longer than an application identifier
				return StatusWords.WRONG_LENGTH;
			}
			if (apdu.isExtendedLength()) {
				// Extended length is for the data which the card returns only. The application, once it is selected, says that the length is wrong;
				// before that, nothing is found. What was selected still is.
				return selected ? StatusWords.WRONG_LENGTH : StatusWords.FILE_NOT_FOUND;
			}
			if (!isApplication(apdu)) {
				// what was selected still is
				return StatusWords.FILE_NOT_FOUND;
			}
			selected = true;
			handler = selectApplication;
			break;
		case 0xCA: // get data: of the application-related data (6E), or of the MTB, from its first occurrence
			if (!selected) {
				handler = null;
				return StatusWords.REFERENCED_DATA_NOT_FOUND;
			}
			if (command[2] == 0x00 && (command[3] & 0xFF) == 0x6E) {
				handler = getApplicationRelatedData;
			} else {
				mobileTicketBundleReturned = false;
				handler = getMobileTicketBundle;
			}
			break;
		case 0xCC: // get next data
			if (!selected) {
				return notSelected();
			}
			if (mobileTicketBundleReturned) {
				// the card has one MTB
				handler = null;
				return StatusWords.REFERENCED_DATA_NOT_FOUND;
			}
			handler = getMobileTicketBundle;
			break;
		case 0x88:
			if (!selected) {
				return notSelected();
			}
			if (apdu.getNc() != CHALLENGE_LENGTH || apdu.isExtendedLength()) {
				// extended length is for the data which the card returns only: the challenge and the signature fit without it
				handler = null;
				return StatusWords.WRONG_LENGTH;
			}
			handler = internalAuthenticate;
			break;
		case 0xC0: // get response: of the handler which it follows
			if (!selected) {
				return notSelected();
			}
			if (handler == null || !more) {
				// there is nothing left of a response
				handler = null;
				return StatusWords.NO_PRECISE_DIAGNOSIS;
			}
			return returned(command, handler.getResponse(command));
		default:
			return StatusWords.INSTRUCTION_NOT_SUPPORTED;
		}
		return returned(command, handler.command(command));
	}

	/**
	 * The card is read as by a reader which supports extended length, so that the reader asks for the MTB with an extended Le if the application-related data
	 * of the card says that it returns longer responses. For a reader which does not, read the card through another exchange, such as
	 * {@code card::transceive}, which says that it does not.
	 *
	 * @return true
	 */

	@Override
	public boolean isExtendedLengthSupported() {
		return true;
	}

	private byte[] notSelected() {
		handler = null;
		return StatusWords.CLASS_NOT_SUPPORTED;
	}

	// the MTB is returned, so that there is no next, from when the card starts to return it: also if the reader does not get the rest of it. A card which
	// answers that the command was wrong (as 6Cxx, for another Le) has not started
	private byte[] returned(byte[] command, byte[] response) {
		if (handler == getMobileTicketBundle && (StatusWords.isSuccess(response) || StatusWords.isMore(response))) {
			mobileTicketBundleReturned = true;
		}
		// A rejected length does not consume pending data: GET RESPONSE can be sent again with another Le.
		if (!StatusWords.isWrongLength(response) && !StatusWords.isWrongLe(response)) {
			more = StatusWords.isMore(response);
		}
		return response;
	}

	// SELECT by name (P1 04) of the provider, of its application of MTS7, or of that application with its version: the start of the application identifier,
	// but not more of it
	private static boolean isApplication(CommandAPDU apdu) {
		byte[] name = apdu.getData();
		if (apdu.getP1() != 0x04 || name.length < PROVIDER_LENGTH || name.length > APPLICATION.length) {
			return false;
		}
		for (int i = 0; i < name.length; i++) {
			if (name[i] != APPLICATION[i]) {
				return false;
			}
		}
		return true;
	}

	/**
	 * A new card which is as this card was when it was built: the same resources (keys, certificate, application-related data), and handlers of its own
	 * which have not been asked anything. A handler keeps track of what it has been asked, also from one read to the next, so a card which is to be
	 * read again as it was the first time is copied.
	 * <p>
	 * The copy shares the resources of this card, so it carries on where this card is, as a real card which is read again does: its signature counter goes
	 * on from the signatures of this card, and the challenges of {@linkplain #read()} go on from the random source of this card. It also shares an object
	 * which the test gave to an option, such as a handler given to {@code handler(..)}.
	 *
	 * @return the copy
	 */

	public EmulatedMts7Card copy() {
		if (choices == null) {
			throw new IllegalStateException("Only a card which was built with a builder can be copied");
		}
		HandlersBuilder builder = new HandlersBuilder(resources);
		for (Consumer<HandlersBuilder> choice : choices) {
			choice.accept(builder);
		}
		return builder.build();
	}

	/**
	 * Read the card as a reader does, with a challenge which is random: select application, the application-related data if the select application
	 * response does not have it, the MTB, and internal authenticate. The exchanges are what a device sends to a backend.
	 *
	 * @return the commands which were sent, and the responses of the card
	 * @throws IOException   if the card does not respond
	 * @throws Mts7Exception if the card cannot be read
	 */

	public Mts7ApduExchanges read() throws IOException, Mts7Exception {
		return read(resources.getRandom());
	}

	/**
	 * Read the card as a reader does.
	 *
	 * @param random where the challenge comes from
	 * @return the commands which were sent, and the responses of the card
	 * @throws IOException   if the card does not respond
	 * @throws Mts7Exception if the card cannot be read
	 */

	public Mts7ApduExchanges read(Random random) throws IOException, Mts7Exception {
		return new Mts7ApduExchangesFactory(random).createCard(this, null);
	}

	/**
	 * @return the commands received so far
	 */

	public List<byte[]> getCommands() {
		return commands;
	}

	/**
	 * @return the responses returned so far, in the order of the commands. A command which the card did not respond to has none, and is the last.
	 */

	public List<byte[]> getResponses() {
		return responses;
	}

	/**
	 * @return what the card has, and its handlers share
	 */

	public EmulatedMts7CardResources getResources() {
		return resources;
	}
}
