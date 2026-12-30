package no.entur.abt.bob.mts7.reader;

import static no.entur.abt.bob.mts7.emulator.assertions.Mts7CardAssertions.assertThat;
import static no.entur.abt.bob.mts7.emulator.assertions.EmulatedMts7CardAssertions.assertThat;
import static no.entur.abt.bob.mts7.emulator.assertions.EmulatedMts7CardAssertions.assertThatRead;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.math.BigInteger;
import java.security.interfaces.RSAPublicKey;
import java.security.interfaces.ECPublicKey;
import java.security.KeyPair;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import no.entur.abt.bob.api.pm.model.MtbJwkPublic;
import no.entur.abt.bob.mts7.api.LifecycleStatus;
import no.entur.abt.bob.mts7.api.Mts7Card;
import no.entur.abt.bob.mts7.api.apdu.CommandAPDU;
import no.entur.abt.bob.mts7.api.exception.InvalidCardMts7Exception;
import no.entur.abt.bob.mts7.api.exception.ReaderMts7Exception;
import no.entur.abt.bob.mts7.api.exception.UnableToSelectApplicationException;
import no.entur.abt.bob.mts7.api.exception.UnexpectedCardResponseException;
import no.entur.abt.bob.mts7.api.util.ByteArrayHexStringConverter;
import no.entur.abt.bob.mts7.core.Mts7ApduPayloadsFactory;
import no.entur.abt.bob.mts7.core.RevokedCards;
import no.entur.abt.bob.mts7.core.UpdatableVerifyMts7CardFactorySupplier;
import no.entur.abt.bob.mts7.core.VerifyKeyPairMts7CardFactory;
import no.entur.abt.bob.mts7.core.VerifyMts7CardFactory;
import no.entur.abt.bob.mts7.core.exception.KeyPairInvalidCardMts7Exception;
import no.entur.abt.bob.mts7.core.exception.RevokedCardInvalidCardMts7Exception;
import no.entur.abt.bob.mts7.core.exception.ValidityPeriodInvalidCardMts7Exception;
import no.entur.abt.bob.mts7.core.exception.NonCompliantIccKeyInvalidCardMts7Exception;
import no.entur.abt.bob.mts7.core.exception.TrustChainInvalidCardMts7Exception;
import no.entur.abt.bob.mts7.core.pki.ParticipantPublicKeys;
import no.entur.abt.bob.mts7.core.pki.jws.VerifiedParticipantMetadata;
import no.entur.abt.bob.mts7.emulator.EmulatedMts7Card;
import no.entur.abt.bob.mts7.emulator.EmulatedMts7CardIssuer;
import no.entur.abt.bob.mts7.emulator.EmulatedMts7CardResources;
import no.entur.abt.bob.mts7.mtb.CborArrayLengthEncoding;
import no.entur.abt.bob.mts7.mtb.TokenPublicKey;
import no.entur.abt.bob.mts7.reader.processor.VerifyKeyPairMts7ProcessorFactory;
import no.entur.abt.bob.mts7.reader.processor.VerifyTrustChainMts7ProcessorFactory;
import no.entur.abt.bob.mts7.simple.api.Mts7ApduExchange;
import no.entur.abt.bob.mts7.simple.reader.DefaultMts7Exchange;
import no.entur.abt.bob.mts7.test.apdu.Mts7Commands;
import no.entur.abt.bob.mts7.test.util.MockRandomFactory;

/**
 * The emulated card itself: that a valid card is verified with any challenge, on the backend and on the device, however it is read, and that its options do
 * what they say. The cards which are forged or cloned, and the sabotages, are in the example module and in {@linkplain EmulatedMts7CardSabotageTest}.
 * <p>
 * On the backend, everything is read first and then verified. On the device, the card is verified while it is read. A card is read once, so each test has a
 * card for each.
 */

public class EmulatedMts7CardTest {

	// what a reader selects: the 6 bytes of the RID and the application (MTS7 section 4.1.1)
	private static final byte[] SELECTED_APPLICATION_IDENTIFIER = ByteArrayHexStringConverter.hexStringToByteArray("A00000078101");

	// select application with Le, as the reader sends it, so that the card can return its File Management Data
	private static final byte[] SELECT_BOB_COMMAND = Mts7Commands.newSelectBuilder(SELECTED_APPLICATION_IDENTIFIER)
			.withNe(256)
			.build()
			.getBytes();

	private static final byte[] GET_APPLICATION_RELATED_DATA_COMMAND = Mts7Commands.newGetDataBuilder(0x6E)
			.withNe(256)
			.build()
			.getBytes();

	private static final byte[] GET_NEXT_DATA_COMMAND = Mts7Commands.newGetNextDataBuilder(0x7F21)
			.withNe(65536)
			.build()
			.getBytes();

	// an issuer which signs with ES256, and one which signs with RS256; the verifier has the keys of both
	private static EmulatedMts7CardIssuer ecIssuer;
	private static EmulatedMts7CardIssuer rsaIssuer;
	private static ParticipantPublicKeys keys;

	// reads each card on the backend and on the device
	private static EmulatedMts7CardVerifiers verifiers;

	// the key pair of a card with an RSA key: made once, as that takes a while
	private static KeyPair rsaCardKeyPair;

	@BeforeAll
	public static void createIssuers() throws Exception {
		ecIssuer = EmulatedMts7CardIssuer.ec(10, "10:1");
		rsaIssuer = EmulatedMts7CardIssuer.rsa(11, "11:1");
		keys = ParticipantPublicKeys.newBuilder()
				.withParticipants(EmulatedMts7CardIssuer.toParticipantMetadata(ecIssuer, rsaIssuer))
				.build();

		rsaCardKeyPair = EmulatedMts7CardIssuer.generateRsaKeyPair();

		verifiers = new EmulatedMts7CardVerifiers(keys);
	}

	@AfterAll
	public static void closeVerifier() {
		verifiers.close();
	}

	// valid cards, with an EC key or an RSA key, from an issuer which signs with ES256 or with RS256

	@Test
	public void testEcCardFromEcIssuer() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(ecIssuer).build();

		assertThat(card).isVerifiedByAll(verifiers);
	}

	@Test
	public void testRsaCardFromEcIssuer() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(ecIssuer)
				.withKeyPair(rsaCardKeyPair)
				.build();

		assertThat(card).isVerifiedByAll(verifiers);
	}

	@Test
	public void testEcCardFromRsaIssuer() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(rsaIssuer).build();

		assertThat(card).isVerifiedByAll(verifiers);
	}

	@Test
	public void testRsaCardFromRsaIssuer() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(rsaIssuer)
				.withKeyPair(rsaCardKeyPair)
				.build();

		assertThat(card).isVerifiedByAll(verifiers);
	}

	// how a valid card is read

	@Test
	public void testCardWithoutExtendedLength() throws Exception {
		// the card rejects an extended Le, and the reader asks again with a short one
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(ecIssuer)
				.withExtendedLength(false)
				.build();

		assertThat(card).isVerifiedByAll(verifiers);
	}

	@Test
	public void testCardWhichReturnsItsMobileTicketBundleInParts() throws Exception {
		// parts of 50 bytes, with response chaining
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(ecIssuer)
				.withExtendedLength(false)
				.withMaximumResponseLength(50)
				.build();

		assertThat(card).isVerifiedByAll(verifiers);
	}

	@Test
	public void testCardWhichReturnsItsMobileTicketBundleInPartsWithoutSayingHowMuchIsLeft() throws Exception {
		// 61 00 after each part, so the reader asks for up to 256 bytes, and gets the next part of 50
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(ecIssuer)
				.withExtendedLength(false)
				.withMaximumResponseLength(50)
				.withRemainingLength(false)
				.build();

		assertThat(card).isVerifiedByAll(verifiers);
	}

	@Test
	public void testRsaCardWhichReturnsItsMobileTicketBundleInParts() throws Exception {
		// the MTB of an RSA card from an RSA issuer is the longest
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(rsaIssuer)
				.withKeyPair(rsaCardKeyPair)
				.withMaximumResponseLength(100)
				.build();

		assertThat(card).isVerifiedByAll(verifiers);
	}

	@Test
	public void testCardWithoutFileManagementData() throws Exception {
		// nothing but success to select application, so the reader asks for the application-related data
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(ecIssuer)
				.withSelectApplication(select -> select.empty())
				.build();

		assertThat(card).isVerifiedByAll(verifiers);
	}

	@Test
	public void testSelectApplicationResponseWithoutApplicationRelatedData() throws Exception {
		// a File Control Information template, which is valid, but does not have the application-related data: the reader asks for it
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(ecIssuer)
				.withSelectApplication(select -> select.response(new byte[] { 0x6F, 0x03, (byte) 0x84, 0x01, 0x00, (byte) 0x90, 0x00 }))
				.build();

		assertThat(card).isVerifiedByAll(verifiers);
	}

	@Test
	public void testEveryResponseInParts() throws Exception {
		// a card may return any response with response chaining, not only its MTB
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(ecIssuer)
				.withSelectApplication(select -> select.inParts(16))
				.withGetMobileTicketBundle(mtb -> mtb.inParts(16))
				.withInternalAuthenticate(authenticate -> authenticate.inParts(16))
				.build();

		assertThat(card).isVerifiedByAll(verifiers);
	}

	@Test
	public void testEveryResponseOfAnRsaCardInParts() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(ecIssuer)
				.withKeyPair(rsaCardKeyPair)
				.withSelectApplication(select -> select.inParts(16))
				.withGetMobileTicketBundle(mtb -> mtb.inParts(16))
				.withInternalAuthenticate(authenticate -> authenticate.inParts(16))
				.build();

		assertThat(card).isVerifiedByAll(verifiers);
	}

	@Test
	public void testApplicationRelatedDataInParts() throws Exception {
		// the application-related data, which the reader asks for when the select application response does not have it
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(ecIssuer)
				.withSelectApplication(select -> select.empty())
				.withGetApplicationRelatedData(data -> data.inParts(4))
				.build();

		assertThat(card).isVerifiedByAll(verifiers);
	}

	@Test
	public void testCardWhichOnlySignsWhenAskedForTheExactLength() throws Exception {
		// the card says which Le to ask with, and the reader asks again
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(ecIssuer)
				.withInternalAuthenticate(authenticate -> authenticate.exactLe())
				.build();

		assertThat(card).isVerifiedByAll(verifiers);
	}

	@Test
	public void testRsaCardWhichOnlySignsWhenAskedForTheExactLength() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(ecIssuer)
				.withKeyPair(rsaCardKeyPair)
				.withInternalAuthenticate(authenticate -> authenticate.exactLe())
				.build();

		assertThat(card).isVerifiedByAll(verifiers);
	}

	@Test
	public void testCardWhichOnlySignsWhenAskedForTheExactLengthAndThenInParts() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(ecIssuer)
				.withInternalAuthenticate(authenticate -> authenticate.exactLe().inParts(20))
				.build();

		assertThat(card).isVerifiedByAll(verifiers);
	}

	// the length encoding of the array of the Issuer Signed Ticket Bundle: the issuer signs the array in the same representation (MTS1 section 2.3). The
	// emulator encodes both itself, and the library verifies them.

	@Test
	public void testArrayLengthInTwoBytes() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(ecIssuer)
				.withArrayLengthEncoding(CborArrayLengthEncoding.TWO_BYTES)
				.build();

		assertThat(card).isVerifiedByAll(verifiers);
	}

	@Test
	public void testArrayLengthInThreeBytes() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(ecIssuer)
				.withArrayLengthEncoding(CborArrayLengthEncoding.THREE_BYTES)
				.build();

		assertThat(card).isVerifiedByAll(verifiers);
	}

	@Test
	public void testArrayOfIndefiniteLength() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(ecIssuer)
				.withArrayLengthEncoding(CborArrayLengthEncoding.INDEFINITE_LENGTH)
				.build();

		assertThat(card).isVerifiedByAll(verifiers);
	}

	@Test
	public void testArrayOfIndefiniteLengthFromRsaIssuer() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(rsaIssuer)
				.withArrayLengthEncoding(CborArrayLengthEncoding.INDEFINITE_LENGTH)
				.build();

		assertThat(card).isVerifiedByAll(verifiers);
	}

	@Test
	public void testMapsOfIndefiniteLength() throws Exception {
		// the header, its token public key and the Ticket Bundle: the elements are byte strings of definite length still, which the issuer signs as they are
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(ecIssuer)
				.withIndefiniteLengthMaps(true)
				.build();

		assertThat(card).isVerifiedByAll(verifiers);
	}

	@Test
	public void testMapsOfIndefiniteLengthOfAnRsaCardFromRsaIssuer() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(rsaIssuer)
				.withKeyPair(rsaCardKeyPair)
				.withIndefiniteLengthMaps(true)
				.withArrayLengthEncoding(CborArrayLengthEncoding.INDEFINITE_LENGTH)
				.build();

		assertThat(card).isVerifiedByAll(verifiers);
	}

	// what a card answers instead of what the reader asked for

	@Test
	public void testNoMobileTicketBundle() throws Exception {
		// 6A88 (referenced data not found) to GET NEXT DATA: a card without an MTB, although it must have one
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(ecIssuer)
				.withGetMobileTicketBundle(mtb -> mtb.statusWord(0x6A88))
				.build();

		assertThat(card).isBlamedByAllWith(UnexpectedCardResponseException.class, verifiers);
	}

	@Test
	public void testConditionsOfUseNotSatisfiedToInternalAuthenticate() throws Exception {
		// 6985
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(ecIssuer)
				.withInternalAuthenticate(authenticate -> authenticate.statusWord(0x6985))
				.build();

		assertThat(card).isBlamedByAllWith(UnexpectedCardResponseException.class, verifiers);
	}

	@Test
	public void testFileNotFoundToSelectApplication() throws Exception {
		// 6A82
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(ecIssuer)
				.withSelectApplication(select -> select.statusWord(0x6A82))
				.build();

		assertThat(card).isBlamedByAllWith(UnableToSelectApplicationException.class, verifiers);
	}

	@Test
	public void testNoApplicationRelatedData() throws Exception {
		// 6A88 to GET DATA of the application-related data
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(ecIssuer)
				.withSelectApplication(select -> select.empty())
				.withGetApplicationRelatedData(data -> data.statusWord(0x6A88))
				.build();

		assertThat(card).isBlamedByAllWith(UnexpectedCardResponseException.class, verifiers);
	}

	@Test
	public void testSelectApplicationResponseWithoutStatusWord() throws Exception {
		// a single byte is what the card sent, so the card is to blame
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(ecIssuer)
				.withSelectApplication(select -> select.withoutStatusWord())
				.build();

		assertThat(card).isBlamedByAllWith(UnableToSelectApplicationException.class, verifiers);
	}

	@Test
	public void testApplicationRelatedDataWithoutStatusWord() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(ecIssuer)
				.withSelectApplication(select -> select.empty())
				.withGetApplicationRelatedData(data -> data.withoutStatusWord())
				.build();

		assertThat(card).isBlamedByAllWith(UnexpectedCardResponseException.class, verifiers);
	}

	@Test
	public void testMobileTicketBundleWithoutStatusWord() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(ecIssuer)
				.withGetMobileTicketBundle(mtb -> mtb.withoutStatusWord())
				.build();

		assertThat(card).isBlamedByAllWith(UnexpectedCardResponseException.class, verifiers);
	}

	@Test
	public void testSignatureWithoutStatusWord() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(ecIssuer)
				.withInternalAuthenticate(authenticate -> authenticate.withoutStatusWord())
				.build();

		assertThat(card).isBlamedByAllWith(UnexpectedCardResponseException.class, verifiers);
	}

	@Test
	public void testTooManyPartsIsCardProblem() throws Exception {
		// the reader gives up after 256 GET RESPONSE commands: the MTB of an RSA card, a byte at a time, takes more
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(ecIssuer)
				.withKeyPair(rsaCardKeyPair)
				.withGetMobileTicketBundle(mtb -> mtb.inParts(1))
				.build();

		assertThat(card).isBlamedByAllWith(UnexpectedCardResponseException.class, verifiers);
	}

	@Test
	public void testEndlessDataIsCardProblem() throws Exception {
		// the card keeps returning 200 bytes of data, and that there is more: the reader gives up, also when what it gets looks like a response
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(ecIssuer)
				.withGetMobileTicketBundle(mtb -> mtb.endless(200))
				.build();

		assertThat(card).isBlamedByAllWith(UnexpectedCardResponseException.class, verifiers);
	}

	// certificates which the other tests do not have

	@Test
	public void testClonedRsaCard() throws Exception {
		// the certificate of a card with an RSA key, without its private key
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(ecIssuer)
				.withKeyPair(rsaCardKeyPair)
				.withInternalAuthenticate(authenticate -> authenticate.cloned())
				.build();

		assertThat(card).isBlamedByAllWith(KeyPairInvalidCardMts7Exception.class, verifiers);
	}

	@Test
	public void testCertificateWithoutIssuerId() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(ecIssuer)
				.withIssuerId(null)
				.build();

		assertThat(card).isBlamedByAllWith(InvalidCardMts7Exception.class, verifiers);
	}

	@Test
	public void testCertificateWithoutKeyId() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(ecIssuer)
				.withKeyId(null)
				.build();

		assertThat(card).isBlamedByAllWith(InvalidCardMts7Exception.class, verifiers);
	}

	@Test
	public void testShortApplicationIdentifier() throws Exception {
		// an application identifier which is too short for the participant identifier and the serial
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(ecIssuer)
				.withApplicationIdentifier(new byte[] { (byte) 0xA0, 0x00, 0x00, 0x07, (byte) 0x81, 0x01, 0x01 })
				.build();

		assertThat(card).isBlamedByAllWith(InvalidCardMts7Exception.class, verifiers);
	}

	// what a verifier reads from the card

	@Test
	public void testWhatAVerifierReadsFromTheCard() throws Exception {
		// the participant identifier is that of the issuer (10), as for any card which is valid
		EmulatedMts7Card onBackend = EmulatedMts7Card.newBuilder(ecIssuer)
				.withSerial(0x0114C5C31EBBL)
				.build();
		Mts7Card backend = verifiers.verifyOnBackend(onBackend);
		assertThat(backend).hasParticipantIdentifier(10)
				.hasSerial(new byte[] { 0x00, 0x01, 0x14, (byte) 0xC5, (byte) 0xC3, 0x1E, (byte) 0xBB })
				// the card says what a verifier is to find, so that a test need not have it as constants
				.isOf(onBackend);

		EmulatedMts7Card onDevice = EmulatedMts7Card.newBuilder(ecIssuer)
				.withSerial(0x0114C5C31EBBL)
				.build();
		Mts7Card device = verifiers.verifyOnDevice(onDevice);
		assertThat(device).hasParticipantIdentifier(10)
				.isOf(onDevice);
	}

	// what the certificate of the card says about itself, which the library does not check against the time, so it is passed on with the card

	@Test
	public void testIssuerAndIssuerKeyOfTheCertificateOnTheBackend() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(ecIssuer).build();

		Mts7Card backend = verifiers.verifyOnBackend(card);

		assertThat(backend).isVerified()
				.hasIssuerIdentifier("10")
				.hasIssuerKeyIdentifier("10:1");
	}

	@Test
	public void testIssuerAndIssuerKeyOfTheCertificateOnTheDevice() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(rsaIssuer).build();

		Mts7Card device = verifiers.verifyOnDevice(card);

		assertThat(device).isVerified()
				.hasIssuerIdentifier("11")
				.hasIssuerKeyIdentifier("11:1");
	}

	@Test
	public void testCertificateWithoutValidityPeriod() throws Exception {
		// the default: the certificate does not say from when it is valid, or when it expires
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(ecIssuer).build();

		Mts7Card backend = verifiers.verifyOnBackend(card);

		assertThat(backend).isVerified()
				.hasNotBefore(null)
				.hasExpires(null);
	}

	@Test
	public void testExpiredCertificate() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(ecIssuer)
				.withNotBefore("20200101T000000Z")
				.withExpires("20201231T235959Z")
				.build();

		assertThat(card).isBlamedByAllWith(ValidityPeriodInvalidCardMts7Exception.class, verifiers);
	}

	@Test
	public void testCertificateWhichIsNotValidYet() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(ecIssuer)
				.withNotBefore("29990101T000000Z")
				.build();

		assertThat(card).isBlamedByAllWith(ValidityPeriodInvalidCardMts7Exception.class, verifiers);
	}

	@Test
	public void testFactoryWhichVerifiesTheKeyPairOnlyWithExpiredCertificate() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(ecIssuer)
				.withExpires("20201231T235959Z")
				.build();
		VerifyKeyPairMts7CardFactory factory = new VerifyKeyPairMts7CardFactory(RevokedCards.notChecked());

		assertThatRead(() -> factory.create(card.read())).blamesTheCardWith(ValidityPeriodInvalidCardMts7Exception.class);
	}

	@Test
	public void testCertificateWhichExpiresAtATimeWithAnOffsetAndAFraction() throws Exception {
		// the timestamps need not be in UTC, and may have a fraction of a second (MTS8 section 2.2)
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(ecIssuer)
				.withExpires("20301231T235959.5+0100")
				.build();

		Mts7Card backend = verifiers.verifyOnBackend(card);

		assertThat(backend).isVerified()
				.hasExpires(Instant.parse("2030-12-31T22:59:59.500Z"));
	}

	@Test
	public void testCertificateWhichExpiresAtSomethingWhichIsNotATimestamp() throws Exception {
		// signed by the issuer, but it cannot be told when the certificate expires
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(ecIssuer)
				.withExpires("2030-12-31")
				.build();

		assertThat(card).isBlamedByAllWith(InvalidCardMts7Exception.class, verifiers);
	}

	@Test
	public void testCertificateWhichIsValidFromSomethingWhichIsNotATimestamp() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(ecIssuer)
				.withNotBefore("tomorrow")
				.build();

		assertThat(card).isBlamedByAllWith(InvalidCardMts7Exception.class, verifiers);
	}

	@Test
	public void testForgedCertificateWhichExpiresAtSomethingWhichIsNotATimestamp() throws Exception {
		// the issuer signature comes first: what a forged certificate says about when it expires is not looked at
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(ecIssuer)
				.withSigner(ecIssuer.impostor())
				.withExpires("2030-12-31")
				.build();

		assertThat(card).isBlamedByAllWith(TrustChainInvalidCardMts7Exception.class, verifiers);
	}

	@Test
	public void testFactoryWhichVerifiesTheKeyPairOnlyWithCertificateWhichExpiresAtSomethingWhichIsNotATimestamp() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(ecIssuer)
				.withExpires("2030-12-31")
				.build();
		VerifyKeyPairMts7CardFactory factory = new VerifyKeyPairMts7CardFactory(RevokedCards.notChecked());

		assertThatRead(() -> factory.create(card.read())).blamesTheCardWith(InvalidCardMts7Exception.class);
	}

	@Test
	public void testProcessorWhichVerifiesTheKeyPairOnlyWithCertificateWhichExpiresAtSomethingWhichIsNotATimestamp() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(ecIssuer)
				.withExpires("2030-12-31")
				.build();

		assertThatRead(() -> EmulatedMts7CardVerifiers.process(new VerifyKeyPairMts7ProcessorFactory(verifiers.getExecutor(),
				RevokedCards.notChecked()).create(), card).waitForVerify(0))
				.blamesTheCardWith(InvalidCardMts7Exception.class);
	}

	@Test
	public void testCertificateOfACardWhichIsVerifiedByItsKeyPairOnly() throws Exception {
		// the issuer signature is not checked, so the certificate says what whoever made the card wrote: here a validity period, signed by an impostor
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(ecIssuer)
				.withSigner(ecIssuer.impostor())
				.withExpires("20301231T235959Z")
				.build();
		VerifyKeyPairMts7CardFactory factory = new VerifyKeyPairMts7CardFactory(RevokedCards.notChecked());

		Mts7Card verified = factory.create(card.read());

		assertThat(verified).isVerifiedWithoutTrustChain()
				.hasIssuerIdentifier("10")
				.hasIssuerKeyIdentifier("10:1")
				.hasExpires(Instant.parse("2030-12-31T23:59:59Z"));
	}

	// the application identifier is not signed, so its participant identifier must be the issuer of the certificate, which is

	@Test
	public void testCardOfAnotherParticipantThanItsIssuer() throws Exception {
		// a valid certificate from issuer 10, on a card which says that it is of participant 36
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(ecIssuer)
				.withParticipantId(36)
				.build();

		assertThat(card).isBlamedByAllWith(InvalidCardMts7Exception.class, verifiers);
	}

	@Test
	public void testRsaCardOfAnotherParticipantThanItsIssuer() throws Exception {
		// a valid certificate from issuer 11, on a card which says that it is of participant 10, which is also an issuer
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(rsaIssuer)
				.withParticipantId(10)
				.build();

		assertThat(card).isBlamedByAllWith(InvalidCardMts7Exception.class, verifiers);
	}

	@Test
	public void testThumbprintOfAnEcCard() throws Exception {
		// the emulator works the thumbprint out on its own, and the library must find the same
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(ecIssuer).build();
		Mts7Card verified = verifiers.verifyOnBackend(card);

		assertEquals(16, verified.getThumbprint().length);
		assertThat(verified).hasThumbprint(card.getResources().getThumbprint());
	}

	@Test
	public void testThumbprintOfAnRsaCard() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(ecIssuer)
				.withKeyPair(rsaCardKeyPair)
				.build();
		Mts7Card verified = verifiers.verifyOnBackend(card);

		assertEquals(16, verified.getThumbprint().length);
		assertThat(verified).hasThumbprint(card.getResources().getThumbprint());
	}

	@Test
	public void testLifecycleStatus() throws Exception {
		// 5 is the operational state, of a card which is personalised
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(ecIssuer)
				.withLifecycleStatus(0x05)
				.build();
		Mts7Card verified = verifiers.verifyOnBackend(card);

		assertThat(verified).hasLifecycleStatus(LifecycleStatus.OPERATIONAL);
	}

	@Test
	public void testWithoutLifecycleStatus() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(ecIssuer)
				.withLifecycleStatus(null)
				.build();
		Mts7Card verified = verifiers.verifyOnBackend(card);

		assertThat(verified).isVerified();
	}

	// the lengths of the responses of a valid card

	@Test
	public void testResponsesAreWithinTheLengthsWhichTheCardSays() throws Exception {
		// An RSA card from an RSA issuer has the longest MTB. The card says how long a response may be in its application-related data, and a command
		// says how much it asks for.
		EmulatedMts7Card extendedLength = EmulatedMts7Card.newBuilder(rsaIssuer)
				.withKeyPair(rsaCardKeyPair)
				.withMaximumResponseLength(1024)
				.build();
		assertThat(verifiers.verifyOnBackend(extendedLength)).isVerified();
		assertThat(extendedLength).hasResponsesWithinLengths();
		assertEquals(1026, extendedLength.getResources().getMaximumResponseApduLength());

		EmulatedMts7Card shortLength = EmulatedMts7Card.newBuilder(rsaIssuer)
				.withKeyPair(rsaCardKeyPair)
				.withExtendedLength(false)
				.withMaximumResponseLength(1024)
				.build();
		assertThat(verifiers.verifyOnBackend(shortLength)).isVerified();
		assertThat(shortLength).hasResponsesWithinLengths();
		// a short Le asks for at most 256 bytes
		assertEquals(258, shortLength.getResources().getMaximumResponseApduLength());

		EmulatedMts7Card smallParts = EmulatedMts7Card.newBuilder(rsaIssuer)
				.withKeyPair(rsaCardKeyPair)
				.withMaximumResponseLength(50)
				.build();
		assertThat(verifiers.verifyOnBackend(smallParts)).isVerified();
		assertThat(smallParts).hasResponsesWithinLengths();
	}

	@Test
	public void testInPartsOfAResponseWhichIsAlreadyInParts() throws Exception {
		// the card returns its MTB in parts of 50 bytes, and each of them is returned in parts of 10
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(ecIssuer)
				.withExtendedLength(false)
				.withMaximumResponseLength(50)
				.withSelectApplication(select -> select.inParts(10))
				.withGetMobileTicketBundle(mtb -> mtb.inParts(10))
				.withInternalAuthenticate(authenticate -> authenticate.inParts(10))
				.build();

		assertThat(verifiers.verifyOnBackend(card)).isVerified();

		// ten bytes of data and the status word
		assertThat(card).hasLongestResponseOf(12);
	}

	@Test
	public void testCardWhichAsksForTheLengthOfItsSignature() throws Exception {
		// the card asks for another Le before it signs: 64 bytes for an EC key
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(ecIssuer)
				.withInternalAuthenticate(authenticate -> authenticate.retried())
				.build();

		assertThat(verifiers.verifyOnBackend(card)).isVerified();
		assertThat(card).hasResponsesWithinLengths();
	}

	@Test
	public void testRsaCardWhichAsksForTheLengthOfItsSignature() throws Exception {
		// 256 bytes for an RSA key, which is a Le of 0
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(ecIssuer)
				.withKeyPair(rsaCardKeyPair)
				.withInternalAuthenticate(authenticate -> authenticate.retried())
				.build();

		assertThat(verifiers.verifyOnBackend(card)).isVerified();
		assertThat(card).hasResponsesWithinLengths();
	}

	@Test
	public void testReaderStopsAskingACardWhichNeverFinishes() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(ecIssuer)
				.withGetMobileTicketBundle(mtb -> mtb.endless())
				.build();

		assertThatRead(() -> verifiers.verifyOnBackend(card))
				.blamesTheCardWith(UnexpectedCardResponseException.class);
		assertThat(card).hasStoppedTheReader();
	}

	// a card which is the same every time

	@Test
	public void testCardWhichIsTheSameEveryTime() throws Exception {
		// with the same seeds: the same issuer, the same card, and the same signature of the same challenge
		EmulatedMts7CardIssuer firstIssuer = EmulatedMts7CardIssuer.ec(10, "10:1", EmulatedMts7CardIssuer.random(1));
		EmulatedMts7Card first = EmulatedMts7Card.newBuilder(firstIssuer)
				.withRandom(EmulatedMts7CardIssuer.random(2))
				.build();
		List<Mts7ApduExchange> firstExchanges = first.read(MockRandomFactory.newInstance(new byte[32])).getExchanges();
		byte[] firstSignature = firstExchanges.get(firstExchanges.size() - 1).getResponse();

		EmulatedMts7CardIssuer secondIssuer = EmulatedMts7CardIssuer.ec(10, "10:1", EmulatedMts7CardIssuer.random(1));
		EmulatedMts7Card second = EmulatedMts7Card.newBuilder(secondIssuer)
				.withRandom(EmulatedMts7CardIssuer.random(2))
				.build();
		List<Mts7ApduExchange> secondExchanges = second.read(MockRandomFactory.newInstance(new byte[32])).getExchanges();
		byte[] secondSignature = secondExchanges.get(secondExchanges.size() - 1).getResponse();

		assertArrayEquals(first.getResources().getMobileTicketBundle(), second.getResources().getMobileTicketBundle());
		assertArrayEquals(firstSignature, secondSignature);

		// another seed for the card, another card
		EmulatedMts7CardIssuer thirdIssuer = EmulatedMts7CardIssuer.ec(10, "10:1", EmulatedMts7CardIssuer.random(1));
		EmulatedMts7Card third = EmulatedMts7Card.newBuilder(thirdIssuer)
				.withRandom(EmulatedMts7CardIssuer.random(3))
				.build();
		assertFalse(Arrays.equals(first.getResources().getMobileTicketBundle(), third.getResources().getMobileTicketBundle()));

		// and it is a valid card, for a verifier which has the key of the issuer
		ParticipantPublicKeys issuerKeys = ParticipantPublicKeys.newBuilder()
				.withParticipant(firstIssuer.toParticipantMetadata())
				.build();
		Mts7Card verified = new VerifyMts7CardFactory(issuerKeys, RevokedCards.notChecked()).create(third.read());
		assertThat(verified).isVerified();
	}

	// the signature constraint of the issuer key: the certificate of a card is an ID MTB

	@Test
	public void testCardFromIssuerWhoseKeyIsForTicketsOnly() throws Exception {
		// the signature of the issuer is valid, but the key is not for the certificate of a card
		EmulatedMts7CardIssuer issuer = EmulatedMts7CardIssuer.ec(12, "12:1")
				.withSignatureConstraint(MtbJwkPublic.BobScEnum.TICKET);
		ParticipantPublicKeys issuerKeys = ParticipantPublicKeys.newBuilder()
				.withParticipant(issuer.toParticipantMetadata())
				.build();
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer).build();

		try (EmulatedMts7CardVerifiers issuerVerifiers = new EmulatedMts7CardVerifiers(issuerKeys)) {
			assertThat(card).isBlamedByAllWith(TrustChainInvalidCardMts7Exception.class, issuerVerifiers);
		}
	}

	@Test
	public void testRsaCardFromIssuerWhoseKeyIsForTicketsOnly() throws Exception {
		EmulatedMts7CardIssuer issuer = EmulatedMts7CardIssuer.rsa(13, "13:1")
				.withSignatureConstraint(MtbJwkPublic.BobScEnum.TICKET);
		ParticipantPublicKeys issuerKeys = ParticipantPublicKeys.newBuilder()
				.withParticipant(issuer.toParticipantMetadata())
				.build();
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer).build();

		try (EmulatedMts7CardVerifiers issuerVerifiers = new EmulatedMts7CardVerifiers(issuerKeys)) {
			assertThat(card).isBlamedByAllWith(TrustChainInvalidCardMts7Exception.class, issuerVerifiers);
		}
	}

	@Test
	public void testCardFromIssuerWhoseKeyIsForCardsOnlyOnTheBackend() throws Exception {
		EmulatedMts7CardIssuer issuer = EmulatedMts7CardIssuer.ec(12, "12:1")
				.withSignatureConstraint(MtbJwkPublic.BobScEnum.ID);
		ParticipantPublicKeys issuerKeys = ParticipantPublicKeys.newBuilder()
				.withParticipant(issuer.toParticipantMetadata())
				.build();
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer).build();

		try (EmulatedMts7CardVerifiers issuerVerifiers = new EmulatedMts7CardVerifiers(issuerKeys)) {
			Mts7Card backend = issuerVerifiers.verifyOnBackend(card);

			assertThat(backend).isVerified();
		}
	}

	@Test
	public void testCardFromIssuerWhoseKeyIsForCardsOnlyOnTheDevice() throws Exception {
		EmulatedMts7CardIssuer issuer = EmulatedMts7CardIssuer.ec(12, "12:1")
				.withSignatureConstraint(MtbJwkPublic.BobScEnum.ID);
		ParticipantPublicKeys issuerKeys = ParticipantPublicKeys.newBuilder()
				.withParticipant(issuer.toParticipantMetadata())
				.build();
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer).build();

		try (EmulatedMts7CardVerifiers issuerVerifiers = new EmulatedMts7CardVerifiers(issuerKeys)) {
			Mts7Card device = issuerVerifiers.verifyOnDevice(card);

			assertThat(device).isVerified();
		}
	}

	@Test
	public void testForgedCardFromIssuerWhoseKeyIsForTicketsOnly() throws Exception {
		// rejected for the key, before the signature is looked at
		EmulatedMts7CardIssuer issuer = EmulatedMts7CardIssuer.ec(12, "12:1")
				.withSignatureConstraint(MtbJwkPublic.BobScEnum.TICKET);
		ParticipantPublicKeys issuerKeys = ParticipantPublicKeys.newBuilder()
				.withParticipant(issuer.toParticipantMetadata())
				.build();
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withSigner(issuer.impostor())
				.build();

		try (EmulatedMts7CardVerifiers issuerVerifiers = new EmulatedMts7CardVerifiers(issuerKeys)) {
			assertThat(card).isBlamedByAllWith(TrustChainInvalidCardMts7Exception.class, issuerVerifiers);
		}
	}

	@Test
	public void testCardFromIssuerWhoseKeyIsForTicketsOnlyWhenTheKeyPairOnlyIsVerified() throws Exception {
		// the issuer key is not used, so its constraint is not looked at
		EmulatedMts7CardIssuer issuer = EmulatedMts7CardIssuer.ec(12, "12:1")
				.withSignatureConstraint(MtbJwkPublic.BobScEnum.TICKET);
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer).build();
		VerifyKeyPairMts7CardFactory factory = new VerifyKeyPairMts7CardFactory(RevokedCards.notChecked());

		Mts7Card verified = factory.create(card.read());

		assertThat(verified).isVerifiedWithoutTrustChain();
	}

	// the card with a processor, which is given what is read while it is read

	@Test
	public void testProcessorWhichVerifiesTheTrustChain() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(ecIssuer).build();

		Mts7Card verified = EmulatedMts7CardVerifiers.process(new VerifyTrustChainMts7ProcessorFactory(keys, verifiers.getExecutor(),
				RevokedCards.notChecked()).create(), card).waitForVerify(0);

		assertThat(verified).isVerified();
	}

	@Test
	public void testProcessorWhichVerifiesTheKeyPairOnly() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(ecIssuer).build();

		Mts7Card verified = EmulatedMts7CardVerifiers.process(new VerifyKeyPairMts7ProcessorFactory(verifiers.getExecutor(),
				RevokedCards.notChecked()).create(), card).waitForVerify(0);

		assertThat(verified).isVerifiedWithoutTrustChain();
	}

	@Test
	public void testProcessorWithForgedCard() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(ecIssuer)
				.withSigner(ecIssuer.impostor())
				.build();

		assertThatRead(() -> EmulatedMts7CardVerifiers.process(new VerifyTrustChainMts7ProcessorFactory(keys, verifiers.getExecutor(),
				RevokedCards.notChecked()).create(), card).waitForVerify(0))
				.blamesTheCardWith(TrustChainInvalidCardMts7Exception.class);
	}

	// cards which are revoked, as the verifier is told

	@Test
	public void testRevokedCardOnTheBackend() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(ecIssuer).build();
		byte[] revoked = card.getResources().getThumbprint();
		VerifyMts7CardFactory factory = VerifyMts7CardFactory.newBuilder()
				.withParticipantPublicKeys(keys)
				.withRevokedCards(thumbprint -> Arrays.equals(thumbprint, revoked))
				.build();

		assertThatRead(() -> factory.create(card.read())).blamesTheCardWith(RevokedCardInvalidCardMts7Exception.class);
	}

	@Test
	public void testRevokedCardWithAProcessor() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(ecIssuer).build();
		byte[] revoked = card.getResources().getThumbprint();
		VerifyTrustChainMts7ProcessorFactory factory = VerifyTrustChainMts7ProcessorFactory.newBuilder()
				.withParticipantPublicKeys(keys)
				.withExecutor(verifiers.getExecutor())
				.withRevokedCards(thumbprint -> Arrays.equals(thumbprint, revoked))
				.build();

		assertThatRead(() -> EmulatedMts7CardVerifiers.process(factory.create(), card).waitForVerify(0))
				.blamesTheCardWith(RevokedCardInvalidCardMts7Exception.class);
	}

	@Test
	public void testCardWhichIsNotRevokedOnTheBackend() throws Exception {
		// another card of the same issuer is revoked
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(ecIssuer).build();
		byte[] revoked = EmulatedMts7Card.newBuilder(ecIssuer).build().getResources().getThumbprint();
		VerifyMts7CardFactory factory = VerifyMts7CardFactory.newBuilder()
				.withParticipantPublicKeys(keys)
				.withRevokedCards(thumbprint -> Arrays.equals(thumbprint, revoked))
				.build();

		Mts7Card verified = factory.create(card.read());

		assertThat(verified).isVerified();
	}

	@Test
	public void testCardWhichIsNotRevokedWithAProcessor() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(ecIssuer).build();
		byte[] revoked = EmulatedMts7Card.newBuilder(ecIssuer).build().getResources().getThumbprint();
		VerifyTrustChainMts7ProcessorFactory factory = VerifyTrustChainMts7ProcessorFactory.newBuilder()
				.withParticipantPublicKeys(keys)
				.withExecutor(verifiers.getExecutor())
				.withRevokedCards(thumbprint -> Arrays.equals(thumbprint, revoked))
				.build();

		Mts7Card verified = EmulatedMts7CardVerifiers.process(factory.create(), card).waitForVerify(0);

		assertThat(verified).isVerified();
	}

	@Test
	public void testRevokedCardSaysWhichCardItIs() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(ecIssuer).build();
		byte[] revoked = card.getResources().getThumbprint();
		VerifyMts7CardFactory factory = VerifyMts7CardFactory.newBuilder()
				.withParticipantPublicKeys(keys)
				.withRevokedCards(thumbprint -> true)
				.build();

		RevokedCardInvalidCardMts7Exception exception = assertThrows(RevokedCardInvalidCardMts7Exception.class, () -> factory.create(card.read()));

		assertArrayEquals(revoked, exception.getThumbprint());
	}

	@Test
	public void testForgedCardWithTheKeyOfARevokedCard() throws Exception {
		// not signed by the issuer: rejected for that, before anyone is asked whether it is revoked
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(ecIssuer)
				.withSigner(ecIssuer.impostor())
				.build();
		VerifyMts7CardFactory factory = VerifyMts7CardFactory.newBuilder()
				.withParticipantPublicKeys(keys)
				.withRevokedCards(thumbprint -> true)
				.build();

		assertThatRead(() -> factory.create(card.read())).blamesTheCardWith(TrustChainInvalidCardMts7Exception.class);
	}

	@Test
	public void testRevokedCardWithTheUpdatableSupplier() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(ecIssuer).build();
		byte[] revoked = card.getResources().getThumbprint();
		UpdatableVerifyMts7CardFactorySupplier supplier = UpdatableVerifyMts7CardFactorySupplier.newBuilder()
				.withRevokedCards(thumbprint -> Arrays.equals(thumbprint, revoked))
				.build();
		supplier.update(new VerifiedParticipantMetadata(EmulatedMts7CardIssuer.toParticipantMetadata(ecIssuer, rsaIssuer), null, Collections.emptyList()), null);

		assertThatRead(() -> supplier.getVerifyMts7CardFactory().create(card.read())).blamesTheCardWith(RevokedCardInvalidCardMts7Exception.class);
	}

	@Test
	public void testRevokedCardOnTheBackendWithTheKeyPairOnly() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(ecIssuer).build();
		byte[] revoked = card.getResources().getThumbprint();
		VerifyKeyPairMts7CardFactory factory = new VerifyKeyPairMts7CardFactory(null, thumbprint -> Arrays.equals(thumbprint, revoked));

		assertThatRead(() -> factory.create(card.read())).blamesTheCardWith(RevokedCardInvalidCardMts7Exception.class);
	}

	@Test
	public void testRevokedCardWithAProcessorWithTheKeyPairOnly() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(ecIssuer).build();
		byte[] revoked = card.getResources().getThumbprint();
		VerifyKeyPairMts7ProcessorFactory factory = new VerifyKeyPairMts7ProcessorFactory(null, verifiers.getExecutor(),
				thumbprint -> Arrays.equals(thumbprint, revoked));

		assertThatRead(() -> EmulatedMts7CardVerifiers.process(factory.create(), card).waitForVerify(0))
				.blamesTheCardWith(RevokedCardInvalidCardMts7Exception.class);
	}

	@Test
	public void testCardWhichIsNotRevokedOnTheBackendWithTheKeyPairOnly() throws Exception {
		// another card of the same issuer is revoked
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(ecIssuer).build();
		byte[] revoked = EmulatedMts7Card.newBuilder(ecIssuer).build().getResources().getThumbprint();
		VerifyKeyPairMts7CardFactory factory = new VerifyKeyPairMts7CardFactory(null, thumbprint -> Arrays.equals(thumbprint, revoked));

		Mts7Card verified = factory.create(card.read());

		assertThat(verified).hasVerifiedKeyPair();
	}

	@Test
	public void testCardWhichIsNotRevokedWithAProcessorWithTheKeyPairOnly() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(ecIssuer).build();
		byte[] revoked = EmulatedMts7Card.newBuilder(ecIssuer).build().getResources().getThumbprint();
		VerifyKeyPairMts7ProcessorFactory factory = new VerifyKeyPairMts7ProcessorFactory(null, verifiers.getExecutor(),
				thumbprint -> Arrays.equals(thumbprint, revoked));

		Mts7Card verified = EmulatedMts7CardVerifiers.process(factory.create(), card).waitForVerify(0);

		assertThat(verified).hasVerifiedKeyPair();
	}

	@Test
	public void testRevokedCardWhichIsSignedBySomeoneElseWithTheKeyPairOnly() throws Exception {
		// the certificate is not verified, so the card is the revoked one for as long as it has its private key
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(ecIssuer)
				.withSigner(ecIssuer.impostor())
				.build();
		byte[] revoked = card.getResources().getThumbprint();
		VerifyKeyPairMts7CardFactory factory = new VerifyKeyPairMts7CardFactory(null, thumbprint -> Arrays.equals(thumbprint, revoked));

		assertThatRead(() -> factory.create(card.read())).blamesTheCardWith(RevokedCardInvalidCardMts7Exception.class);
	}

	// a card which answers as the card of Samtrafiken on a reader did

	@Test
	public void testSamtrafikenCardOnTheBackend() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(ecIssuer)
				.asSamtrafikenCard()
				.build();
		VerifyMts7CardFactory factory = VerifyMts7CardFactory.newBuilder()
				.withParticipantPublicKeys(keys)
				.withRevokedCards(RevokedCards.notChecked())
				.build();

		Mts7Card verified = factory.create(card.read());

		assertThat(verified).isVerified();
	}

	@Test
	public void testSamtrafikenCardWithAProcessor() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(ecIssuer)
				.asSamtrafikenCard()
				.build();
		VerifyTrustChainMts7ProcessorFactory factory = VerifyTrustChainMts7ProcessorFactory.newBuilder()
				.withParticipantPublicKeys(keys)
				.withExecutor(verifiers.getExecutor())
				.withRevokedCards(RevokedCards.notChecked())
				.build();

		Mts7Card verified = EmulatedMts7CardVerifiers.process(factory.create(), card).waitForVerify(0);

		assertThat(verified).isVerified();
	}

	// a card which answers as the card of Fidesmo on a reader did

	@Test
	public void testFidesmoCard() throws Exception {
		// the reader asks for the MTB with an extended Le, which the card rejects, and then with a short one, which has room for all of it
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(ecIssuer)
				.asFidesmoCard()
				.build();

		assertThat(card).isVerifiedByAll(verifiers);
		assertThat(card).hasResponsesWithinLengths();
	}

	@Test
	public void testFidesmoCardOnTheBackend() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(ecIssuer)
				.asFidesmoCard()
				.build();
		VerifyMts7CardFactory factory = VerifyMts7CardFactory.newBuilder()
				.withParticipantPublicKeys(keys)
				.withRevokedCards(RevokedCards.notChecked())
				.build();

		Mts7Card verified = factory.create(card.read());

		assertThat(verified).isVerified();
		assertEquals(256, verified.getMaximumResponseApduLength());
	}

	@Test
	public void testFidesmoCardWithAProcessor() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(ecIssuer)
				.asFidesmoCard()
				.build();
		VerifyTrustChainMts7ProcessorFactory factory = VerifyTrustChainMts7ProcessorFactory.newBuilder()
				.withParticipantPublicKeys(keys)
				.withExecutor(verifiers.getExecutor())
				.withRevokedCards(RevokedCards.notChecked())
				.build();

		Mts7Card verified = EmulatedMts7CardVerifiers.process(factory.create(), card).waitForVerify(0);

		assertThat(verified).isVerified();
	}

	@Test
	public void testFidesmoCardWithALongerMobileTicketBundle() throws Exception {
		// An MTB which does not fit in one response: 256 bytes and 61 00, and the rest to GET RESPONSE. That is 258 bytes, more than the 256 of the
		// extended length information of the card, which seems to count bytes of data, so the responses are not within lengths as they are read here.
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(ecIssuer)
				.withNotBefore("20230616T110236Z")
				.withExpires("20301231T235959Z")
				.asFidesmoCard()
				.build();

		assertThat(card).isVerifiedByAll(verifiers);
		assertThat(card).hasLongestResponseOf(258);
	}

	@Test
	public void testFidesmoCardWithAnRsaKey() throws Exception {
		// the MTB in parts of 256 bytes and 61 00, and the rest to GET RESPONSE, and the signature of 256 bytes and 90 00
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(rsaIssuer)
				.withKeyPair(rsaCardKeyPair)
				.asFidesmoCard()
				.build();

		assertThat(card).isVerifiedByAll(verifiers);
		assertThat(card).hasLongestResponseOf(258);
	}

	// a card which answers as the Norway prototype 1 card on a reader did

	@Test
	public void testNorwayPrototype1Card() throws Exception {
		// the MTB is shorter than 256 bytes here, and comes in one response
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(ecIssuer)
				.asNorwayPrototype1Card()
				.build();

		assertThat(card).isVerifiedByAll(verifiers);
		assertThat(card).hasResponsesWithinLengths();
	}

	@Test
	public void testNorwayPrototype1CardIsReadWithoutExtendedLength() throws Exception {
		// the reader supports extended length, but the card says that its responses are at most 256 bytes, so there is no round trip with an extended Le
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(ecIssuer)
				.asNorwayPrototype1Card()
				.build();

		card.read();

		for (byte[] command : card.getCommands()) {
			assertFalse(new CommandAPDU(command).isExtendedLength(), "Extended length: " + ByteArrayHexStringConverter.toHexString(command));
		}
	}

	@Test
	public void testNorwayPrototype1CardOnTheBackend() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(ecIssuer)
				.asNorwayPrototype1Card()
				.build();
		VerifyMts7CardFactory factory = VerifyMts7CardFactory.newBuilder()
				.withParticipantPublicKeys(keys)
				.withRevokedCards(RevokedCards.notChecked())
				.build();

		Mts7Card verified = factory.create(card.read());

		assertThat(verified).isVerified();
		assertEquals(256, verified.getMaximumCommandApduLength());
		assertEquals(256, verified.getMaximumResponseApduLength());
	}

	@Test
	public void testNorwayPrototype1CardWithAProcessor() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(ecIssuer)
				.asNorwayPrototype1Card()
				.build();
		VerifyTrustChainMts7ProcessorFactory factory = VerifyTrustChainMts7ProcessorFactory.newBuilder()
				.withParticipantPublicKeys(keys)
				.withExecutor(verifiers.getExecutor())
				.withRevokedCards(RevokedCards.notChecked())
				.build();

		Mts7Card verified = EmulatedMts7CardVerifiers.process(factory.create(), card).waitForVerify(0);

		assertThat(verified).isVerified();
	}

	@Test
	public void testNorwayPrototype1CardWithALongerMobileTicketBundle() throws Exception {
		// An MTB which does not fit in one response: 256 bytes and 61xx with the bytes which are left, and the rest to GET RESPONSE. That is 258 bytes,
		// more than the 256 of the extended length information of the card, which seems to count bytes of data, so the responses are not within lengths
		// as they are read here.
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(ecIssuer)
				.withNotBefore("20230616T110236Z")
				.withExpires("20301231T235959Z")
				.asNorwayPrototype1Card()
				.build();

		assertThat(card).isVerifiedByAll(verifiers);
		assertThat(card).hasLongestResponseOf(258);
	}

	@Test
	public void testNorwayPrototype1CardWithAnRsaKey() throws Exception {
		// the MTB in parts of 256 bytes and 61xx, and the rest to GET RESPONSE, and the signature of 256 bytes and 90 00
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(rsaIssuer)
				.withKeyPair(rsaCardKeyPair)
				.asNorwayPrototype1Card()
				.build();

		assertThat(card).isVerifiedByAll(verifiers);
		assertThat(card).hasLongestResponseOf(258);
	}

	// more certificates which the other tests do not have

	@Test
	public void testCertificateOfAnotherCard() throws Exception {
		// the card returns the certificate of another card of the same issuer, which it does not have the private key for
		byte[] other = EmulatedMts7Card.newBuilder(ecIssuer).build().getResources().getMobileTicketBundle();

		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(ecIssuer)
				.withGetMobileTicketBundle(mtb -> mtb.valid(other))
				.build();

		assertThat(card).isBlamedByAllWith(KeyPairInvalidCardMts7Exception.class, verifiers);
	}

	@Test
	public void testRsaKeyWhichIsNotOf2048Bits() throws Exception {
		// MTS7 has RSA keys of 2048 bits. The certificate names a modulus of 1024 bits; no such key is made, as the key of the card is rejected before
		// anything is verified with it.
		TokenPublicKey shortKey = new TokenPublicKey();
		shortKey.setKty("RSA");
		shortKey.setN(EmulatedMts7CardIssuer.toBase64Url(BigInteger.ONE.shiftLeft(1023).add(BigInteger.ONE), 0));
		shortKey.setE(EmulatedMts7CardIssuer.toBase64Url(BigInteger.valueOf(65537), 0));

		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(ecIssuer)
				.withTokenPublicKey(shortKey)
				.build();

		assertThat(card).isBlamedByAllWith(NonCompliantIccKeyInvalidCardMts7Exception.class, verifiers);
	}

	// The key of the card is written in one way only (RFC 7518): its thumbprint, which is the token identifier, is a hash of the key as it is written.
	// These cards have their own key, and both signatures are valid.

	@Test
	public void testEcKeyWithACoordinateWithALeadingZeroByte() throws Exception {
		KeyPair keyPair = EmulatedMts7CardIssuer.generateEcKeyPair();
		TokenPublicKey key = EmulatedMts7CardResources.toTokenPublicKey(keyPair);
		key.setX(EmulatedMts7CardIssuer.toBase64Url(((ECPublicKey) keyPair.getPublic()).getW().getAffineX(), 33));

		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(ecIssuer)
				.withKeyPair(keyPair)
				.withTokenPublicKey(key)
				.build();

		assertThat(card).isBlamedByAllWith(NonCompliantIccKeyInvalidCardMts7Exception.class, verifiers);
	}

	@Test
	public void testEcKeyWithACoordinateWithoutItsLeadingZeroByte() throws Exception {
		// about one key in 128 has a coordinate which starts with a zero byte, which an issuer which writes numbers with as few bytes as they need
		// leaves out: 31 bytes, where RFC 7518 has 32
		SecureRandom random = EmulatedMts7CardIssuer.random(1);
		KeyPair keyPair = EmulatedMts7CardIssuer.generateEcKeyPair(random);
		while (((ECPublicKey) keyPair.getPublic()).getW().getAffineX().bitLength() > 248) {
			keyPair = EmulatedMts7CardIssuer.generateEcKeyPair(random);
		}
		TokenPublicKey key = EmulatedMts7CardResources.toTokenPublicKey(keyPair);
		key.setX(EmulatedMts7CardIssuer.toBase64Url(((ECPublicKey) keyPair.getPublic()).getW().getAffineX(), 0));

		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(ecIssuer)
				.withKeyPair(keyPair)
				.withTokenPublicKey(key)
				.build();

		assertThat(card).isBlamedByAllWith(NonCompliantIccKeyInvalidCardMts7Exception.class, verifiers);
	}

	@Test
	public void testEcKeyWithACoordinateWhichStartsWithAZeroByte() throws Exception {
		// the same kind of key, written with all of its 32 bytes
		SecureRandom random = EmulatedMts7CardIssuer.random(1);
		KeyPair keyPair = EmulatedMts7CardIssuer.generateEcKeyPair(random);
		while (((ECPublicKey) keyPair.getPublic()).getW().getAffineX().bitLength() > 248) {
			keyPair = EmulatedMts7CardIssuer.generateEcKeyPair(random);
		}

		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(ecIssuer)
				.withKeyPair(keyPair)
				.build();

		assertThat(verifiers.verifyOnBackend(card)).isVerified();
	}

	@Test
	public void testEcKeyWithACoordinateWithPadding() throws Exception {
		KeyPair keyPair = EmulatedMts7CardIssuer.generateEcKeyPair();
		TokenPublicKey key = EmulatedMts7CardResources.toTokenPublicKey(keyPair);
		key.setY(key.getY() + "=");

		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(ecIssuer)
				.withKeyPair(keyPair)
				.withTokenPublicKey(key)
				.build();

		assertThat(card).isBlamedByAllWith(NonCompliantIccKeyInvalidCardMts7Exception.class, verifiers);
	}

	@Test
	public void testEcKeyWithACoordinateWithALineBreak() throws Exception {
		KeyPair keyPair = EmulatedMts7CardIssuer.generateEcKeyPair();
		TokenPublicKey key = EmulatedMts7CardResources.toTokenPublicKey(keyPair);
		key.setX(key.getX().substring(0, 20) + "\n" + key.getX().substring(20));

		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(ecIssuer)
				.withKeyPair(keyPair)
				.withTokenPublicKey(key)
				.build();

		assertThat(card).isBlamedByAllWith(NonCompliantIccKeyInvalidCardMts7Exception.class, verifiers);
	}

	@Test
	public void testRsaKeyWithAModulusWithALeadingZeroByte() throws Exception {
		TokenPublicKey key = EmulatedMts7CardResources.toTokenPublicKey(rsaCardKeyPair);
		key.setN(EmulatedMts7CardIssuer.toBase64Url(((RSAPublicKey) rsaCardKeyPair.getPublic()).getModulus(), 257));

		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(ecIssuer)
				.withKeyPair(rsaCardKeyPair)
				.withTokenPublicKey(key)
				.build();

		assertThat(card).isBlamedByAllWith(NonCompliantIccKeyInvalidCardMts7Exception.class, verifiers);
	}

	@Test
	public void testRsaKeyWithAnExponentWithALeadingZeroByte() throws Exception {
		// AAEAAQ, where AQAB is the one way to write 65537
		TokenPublicKey key = EmulatedMts7CardResources.toTokenPublicKey(rsaCardKeyPair);
		key.setE(EmulatedMts7CardIssuer.toBase64Url(((RSAPublicKey) rsaCardKeyPair.getPublic()).getPublicExponent(), 4));

		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(ecIssuer)
				.withKeyPair(rsaCardKeyPair)
				.withTokenPublicKey(key)
				.build();

		assertThat(card).isBlamedByAllWith(NonCompliantIccKeyInvalidCardMts7Exception.class, verifiers);
	}

	@Test
	public void testKeysAsTheEmulatorWritesThemAreVerified() throws Exception {
		// and the same keys, written as RFC 7518 has them
		KeyPair keyPair = EmulatedMts7CardIssuer.generateEcKeyPair();
		EmulatedMts7Card ecCard = EmulatedMts7Card.newBuilder(ecIssuer)
				.withKeyPair(keyPair)
				.withTokenPublicKey(EmulatedMts7CardResources.toTokenPublicKey(keyPair))
				.build();
		EmulatedMts7Card rsaCard = EmulatedMts7Card.newBuilder(ecIssuer)
				.withKeyPair(rsaCardKeyPair)
				.withTokenPublicKey(EmulatedMts7CardResources.toTokenPublicKey(rsaCardKeyPair))
				.build();

		assertThat(verifiers.verifyOnBackend(ecCard)).isVerified();
		assertThat(verifiers.verifyOnBackend(rsaCard)).isVerified();
	}

	@Test
	public void testMajorVersionOf23Bytes() throws Exception {
		// the longest text which has its length in its first byte
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(ecIssuer)
				.withMajorVersion("12345678901234567890123")
				.build();

		assertThatRead(() -> verifiers.verifyOnBackend(card))
				.blamesTheCardWith(InvalidCardMts7Exception.class)
				// the verifier read the version which was written
				.hasMessageContaining("Major version 12345678901234567890123 ");
	}

	@Test
	public void testMajorVersionOf24Bytes() throws Exception {
		// the length is in a byte of its own
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(ecIssuer)
				.withMajorVersion("123456789012345678901234")
				.build();

		assertThatRead(() -> verifiers.verifyOnBackend(card))
				.blamesTheCardWith(InvalidCardMts7Exception.class)
				.hasMessageContaining("Major version 123456789012345678901234 ");
	}

	@Test
	public void testMajorVersionWithCharactersOfSeveralBytes() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(ecIssuer)
				.withMajorVersion("version with æøå, which is more bytes than characters")
				.build();

		assertThatRead(() -> verifiers.verifyOnBackend(card))
				.blamesTheCardWith(InvalidCardMts7Exception.class)
				.hasMessageContaining("Major version version with æøå, which is more bytes than characters ");
	}

	// a read which a reader did not finish

	@Test
	public void testReadWithoutSignatureIsBlamedOnTheReader() throws Exception {
		// A backend which is sent a read without all of the commands blames the reader for that, whatever the card is: here a forged card, which was
		// read up to its certificate, but not asked to sign.
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(ecIssuer)
				.withSigner(ecIssuer.impostor())
				.build();

		DefaultMts7Exchange exchanges = new DefaultMts7Exchange(card);
		exchanges.transceive(SELECT_BOB_COMMAND);
		exchanges.transceive(GET_NEXT_DATA_COMMAND);
		assertEquals(2, exchanges.getExchanges().size());

		assertThrows(ReaderMts7Exception.class, () -> new Mts7ApduPayloadsFactory().createCard(exchanges));
		assertThrows(ReaderMts7Exception.class, () -> new VerifyMts7CardFactory(keys, RevokedCards.notChecked()).create(exchanges));
	}

	@Test
	public void testReadWithApplicationRelatedDataAndWithoutSignatureIsBlamedOnTheReader() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(ecIssuer)
				.withSigner(ecIssuer.impostor())
				.withSelectApplication(select -> select.empty())
				.build();

		DefaultMts7Exchange exchanges = new DefaultMts7Exchange(card);
		exchanges.transceive(SELECT_BOB_COMMAND);
		exchanges.transceive(GET_APPLICATION_RELATED_DATA_COMMAND);
		exchanges.transceive(GET_NEXT_DATA_COMMAND);
		assertEquals(3, exchanges.getExchanges().size());

		assertThrows(ReaderMts7Exception.class, () -> new Mts7ApduPayloadsFactory().createCard(exchanges));
		assertThrows(ReaderMts7Exception.class, () -> new VerifyMts7CardFactory(keys, RevokedCards.notChecked()).create(exchanges));
	}
}
