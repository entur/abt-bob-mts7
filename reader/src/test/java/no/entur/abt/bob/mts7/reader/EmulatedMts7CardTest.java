package no.entur.abt.bob.mts7.reader;

import static no.entur.abt.bob.mts7.test.emulator.EmulatedMts7CardAssertions.assertThat;
import static no.entur.abt.bob.mts7.test.emulator.EmulatedMts7CardAssertions.assertThatRead;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.math.BigInteger;
import java.security.KeyPair;
import java.util.Arrays;
import java.util.List;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import no.entur.abt.bob.mts7.api.InvalidCardMts7Exception;
import no.entur.abt.bob.mts7.api.ReaderMts7Exception;
import no.entur.abt.bob.mts7.api.UnableToSelectApplicationException;
import no.entur.abt.bob.mts7.api.UnexpectedCardResponseException;
import no.entur.abt.bob.mts7.core.LifecycleStatus;
import no.entur.abt.bob.mts7.core.Mts7ApduPayloadsFactory;
import no.entur.abt.bob.mts7.core.Mts7Card;
import no.entur.abt.bob.mts7.core.VerifyMts7CardFactory;
import no.entur.abt.bob.mts7.core.exception.KeyPairInvalidCardMts7Exception;
import no.entur.abt.bob.mts7.core.exception.NonCompliantIccKeyInvalidCardMts7Exception;
import no.entur.abt.bob.mts7.core.exception.TrustChainInvalidCardMts7Exception;
import no.entur.abt.bob.mts7.core.pki.ParticipantPublicKeys;
import no.entur.abt.bob.mts7.mtb.CborArrayLengthEncoding;
import no.entur.abt.bob.mts7.mtb.TokenPublicKey;
import no.entur.abt.bob.mts7.reader.processor.VerifyKeyPairMts7ProcessorFactory;
import no.entur.abt.bob.mts7.reader.processor.VerifyTrustChainMts7ProcessorFactory;
import no.entur.abt.bob.mts7.simple.api.Mts7ApduExchange;
import no.entur.abt.bob.mts7.simple.reader.DefaultMts7Exchange;
import no.entur.abt.bob.mts7.simple.reader.Mts7ApduExchangesFactory;
import no.entur.abt.bob.mts7.test.emulator.EmulatedMts7Card;
import no.entur.abt.bob.mts7.test.emulator.EmulatedMts7CardIssuer;
import no.entur.abt.bob.mts7.test.util.MockRandomFactory;

/**
 * The emulated card itself: that a valid card is verified with any challenge, on the backend and on the device, however it is read, and that its options do
 * what they say. The cards which are forged or cloned, and the sabotages, are in the example module and in {@linkplain EmulatedMts7CardSabotageTest}.
 * <p>
 * On the backend, everything is read first and then verified. On the device, the card is verified while it is read. A card is read once, so each test has a
 * card for each.
 */

public class EmulatedMts7CardTest extends AbstractExecutorTest {

	// an issuer which signs with ES256, and one which signs with RS256; the verifier has the keys of both
	private static EmulatedMts7CardIssuer ecIssuer;
	private static EmulatedMts7CardIssuer rsaIssuer;
	private static ParticipantPublicKeys keys;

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
	}

	// valid cards, with an EC key or an RSA key, from an issuer which signs with ES256 or with RS256

	@Test
	public void testEcCardFromEcIssuer() throws Exception {
		EmulatedMts7Card onBackend = EmulatedMts7Card.newBuilder(ecIssuer).build();
		Mts7Card backend = EmulatedMts7CardReader.verifyOnBackend(onBackend, keys);
		assertTrue(backend.isVerifiedPrivateKeyPresent());
		assertTrue(backend.isVerifiedTrustChain());

		EmulatedMts7Card onDevice = EmulatedMts7Card.newBuilder(ecIssuer).build();
		Mts7Card device = EmulatedMts7CardReader.verifyOnDevice(onDevice, keys, executor);
		assertTrue(device.isVerifiedPrivateKeyPresent());
		assertTrue(device.isVerifiedTrustChain());
	}

	@Test
	public void testRsaCardFromEcIssuer() throws Exception {
		EmulatedMts7Card onBackend = EmulatedMts7Card.newBuilder(ecIssuer)
				.withKeyPair(rsaCardKeyPair)
				.build();
		Mts7Card backend = EmulatedMts7CardReader.verifyOnBackend(onBackend, keys);
		assertTrue(backend.isVerifiedPrivateKeyPresent());
		assertTrue(backend.isVerifiedTrustChain());

		EmulatedMts7Card onDevice = EmulatedMts7Card.newBuilder(ecIssuer)
				.withKeyPair(rsaCardKeyPair)
				.build();
		Mts7Card device = EmulatedMts7CardReader.verifyOnDevice(onDevice, keys, executor);
		assertTrue(device.isVerifiedPrivateKeyPresent());
		assertTrue(device.isVerifiedTrustChain());
	}

	@Test
	public void testEcCardFromRsaIssuer() throws Exception {
		EmulatedMts7Card onBackend = EmulatedMts7Card.newBuilder(rsaIssuer).build();
		Mts7Card backend = EmulatedMts7CardReader.verifyOnBackend(onBackend, keys);
		assertTrue(backend.isVerifiedPrivateKeyPresent());
		assertTrue(backend.isVerifiedTrustChain());

		EmulatedMts7Card onDevice = EmulatedMts7Card.newBuilder(rsaIssuer).build();
		Mts7Card device = EmulatedMts7CardReader.verifyOnDevice(onDevice, keys, executor);
		assertTrue(device.isVerifiedPrivateKeyPresent());
		assertTrue(device.isVerifiedTrustChain());
	}

	@Test
	public void testRsaCardFromRsaIssuer() throws Exception {
		EmulatedMts7Card onBackend = EmulatedMts7Card.newBuilder(rsaIssuer)
				.withKeyPair(rsaCardKeyPair)
				.build();
		Mts7Card backend = EmulatedMts7CardReader.verifyOnBackend(onBackend, keys);
		assertTrue(backend.isVerifiedPrivateKeyPresent());
		assertTrue(backend.isVerifiedTrustChain());

		EmulatedMts7Card onDevice = EmulatedMts7Card.newBuilder(rsaIssuer)
				.withKeyPair(rsaCardKeyPair)
				.build();
		Mts7Card device = EmulatedMts7CardReader.verifyOnDevice(onDevice, keys, executor);
		assertTrue(device.isVerifiedPrivateKeyPresent());
		assertTrue(device.isVerifiedTrustChain());
	}

	// how a valid card is read

	@Test
	public void testCardWithoutExtendedLength() throws Exception {
		// the card rejects an extended Le, and the reader asks again with a short one
		EmulatedMts7Card onBackend = EmulatedMts7Card.newBuilder(ecIssuer)
				.withExtendedLength(false)
				.build();
		Mts7Card backend = EmulatedMts7CardReader.verifyOnBackend(onBackend, keys);
		assertTrue(backend.isVerifiedPrivateKeyPresent());
		assertTrue(backend.isVerifiedTrustChain());

		EmulatedMts7Card onDevice = EmulatedMts7Card.newBuilder(ecIssuer)
				.withExtendedLength(false)
				.build();
		Mts7Card device = EmulatedMts7CardReader.verifyOnDevice(onDevice, keys, executor);
		assertTrue(device.isVerifiedPrivateKeyPresent());
		assertTrue(device.isVerifiedTrustChain());
	}

	@Test
	public void testCardWhichReturnsItsMobileTicketBundleInParts() throws Exception {
		// parts of 50 bytes, with response chaining
		EmulatedMts7Card onBackend = EmulatedMts7Card.newBuilder(ecIssuer)
				.withExtendedLength(false)
				.withMaximumResponseLength(50)
				.build();
		Mts7Card backend = EmulatedMts7CardReader.verifyOnBackend(onBackend, keys);
		assertTrue(backend.isVerifiedPrivateKeyPresent());
		assertTrue(backend.isVerifiedTrustChain());

		EmulatedMts7Card onDevice = EmulatedMts7Card.newBuilder(ecIssuer)
				.withExtendedLength(false)
				.withMaximumResponseLength(50)
				.build();
		Mts7Card device = EmulatedMts7CardReader.verifyOnDevice(onDevice, keys, executor);
		assertTrue(device.isVerifiedPrivateKeyPresent());
		assertTrue(device.isVerifiedTrustChain());
	}

	@Test
	public void testRsaCardWhichReturnsItsMobileTicketBundleInParts() throws Exception {
		// the MTB of an RSA card from an RSA issuer is the longest
		EmulatedMts7Card onBackend = EmulatedMts7Card.newBuilder(rsaIssuer)
				.withKeyPair(rsaCardKeyPair)
				.withMaximumResponseLength(100)
				.build();
		Mts7Card backend = EmulatedMts7CardReader.verifyOnBackend(onBackend, keys);
		assertTrue(backend.isVerifiedPrivateKeyPresent());
		assertTrue(backend.isVerifiedTrustChain());

		EmulatedMts7Card onDevice = EmulatedMts7Card.newBuilder(rsaIssuer)
				.withKeyPair(rsaCardKeyPair)
				.withMaximumResponseLength(100)
				.build();
		Mts7Card device = EmulatedMts7CardReader.verifyOnDevice(onDevice, keys, executor);
		assertTrue(device.isVerifiedPrivateKeyPresent());
		assertTrue(device.isVerifiedTrustChain());
	}

	@Test
	public void testCardWithoutFileManagementData() throws Exception {
		// nothing but success to select application, so the reader asks for the application-related data
		EmulatedMts7Card onBackend = EmulatedMts7Card.newBuilder(ecIssuer)
				.withSelectApplication(select -> select.empty())
				.build();
		Mts7Card backend = EmulatedMts7CardReader.verifyOnBackend(onBackend, keys);
		assertTrue(backend.isVerifiedPrivateKeyPresent());
		assertTrue(backend.isVerifiedTrustChain());

		EmulatedMts7Card onDevice = EmulatedMts7Card.newBuilder(ecIssuer)
				.withSelectApplication(select -> select.empty())
				.build();
		Mts7Card device = EmulatedMts7CardReader.verifyOnDevice(onDevice, keys, executor);
		assertTrue(device.isVerifiedPrivateKeyPresent());
		assertTrue(device.isVerifiedTrustChain());
	}

	@Test
	public void testSelectApplicationResponseWithoutApplicationRelatedData() throws Exception {
		// a File Control Information template, which is valid, but does not have the application-related data: the reader asks for it
		EmulatedMts7Card onBackend = EmulatedMts7Card.newBuilder(ecIssuer)
				.withSelectApplication(select -> select.response(new byte[] { 0x6F, 0x03, (byte) 0x84, 0x01, 0x00, (byte) 0x90, 0x00 }))
				.build();
		Mts7Card backend = EmulatedMts7CardReader.verifyOnBackend(onBackend, keys);
		assertTrue(backend.isVerifiedPrivateKeyPresent());
		assertTrue(backend.isVerifiedTrustChain());

		EmulatedMts7Card onDevice = EmulatedMts7Card.newBuilder(ecIssuer)
				.withSelectApplication(select -> select.response(new byte[] { 0x6F, 0x03, (byte) 0x84, 0x01, 0x00, (byte) 0x90, 0x00 }))
				.build();
		Mts7Card device = EmulatedMts7CardReader.verifyOnDevice(onDevice, keys, executor);
		assertTrue(device.isVerifiedPrivateKeyPresent());
		assertTrue(device.isVerifiedTrustChain());
	}

	@Test
	public void testEveryResponseInParts() throws Exception {
		// a card may return any response with response chaining, not only its MTB
		EmulatedMts7Card onBackend = EmulatedMts7Card.newBuilder(ecIssuer)
				.withSelectApplication(select -> select.inParts(16))
				.withGetMobileTicketBundle(mtb -> mtb.inParts(16))
				.withInternalAuthenticate(authenticate -> authenticate.inParts(16))
				.build();
		Mts7Card backend = EmulatedMts7CardReader.verifyOnBackend(onBackend, keys);
		assertTrue(backend.isVerifiedPrivateKeyPresent());
		assertTrue(backend.isVerifiedTrustChain());

		EmulatedMts7Card onDevice = EmulatedMts7Card.newBuilder(ecIssuer)
				.withSelectApplication(select -> select.inParts(16))
				.withGetMobileTicketBundle(mtb -> mtb.inParts(16))
				.withInternalAuthenticate(authenticate -> authenticate.inParts(16))
				.build();
		Mts7Card device = EmulatedMts7CardReader.verifyOnDevice(onDevice, keys, executor);
		assertTrue(device.isVerifiedPrivateKeyPresent());
		assertTrue(device.isVerifiedTrustChain());
	}

	@Test
	public void testEveryResponseOfAnRsaCardInParts() throws Exception {
		EmulatedMts7Card onBackend = EmulatedMts7Card.newBuilder(ecIssuer)
				.withKeyPair(rsaCardKeyPair)
				.withSelectApplication(select -> select.inParts(16))
				.withGetMobileTicketBundle(mtb -> mtb.inParts(16))
				.withInternalAuthenticate(authenticate -> authenticate.inParts(16))
				.build();
		Mts7Card backend = EmulatedMts7CardReader.verifyOnBackend(onBackend, keys);
		assertTrue(backend.isVerifiedPrivateKeyPresent());
		assertTrue(backend.isVerifiedTrustChain());

		EmulatedMts7Card onDevice = EmulatedMts7Card.newBuilder(ecIssuer)
				.withKeyPair(rsaCardKeyPair)
				.withSelectApplication(select -> select.inParts(16))
				.withGetMobileTicketBundle(mtb -> mtb.inParts(16))
				.withInternalAuthenticate(authenticate -> authenticate.inParts(16))
				.build();
		Mts7Card device = EmulatedMts7CardReader.verifyOnDevice(onDevice, keys, executor);
		assertTrue(device.isVerifiedPrivateKeyPresent());
		assertTrue(device.isVerifiedTrustChain());
	}

	@Test
	public void testApplicationRelatedDataInParts() throws Exception {
		// the application-related data, which the reader asks for when the select application response does not have it
		EmulatedMts7Card onBackend = EmulatedMts7Card.newBuilder(ecIssuer)
				.withSelectApplication(select -> select.empty())
				.withGetApplicationRelatedData(data -> data.inParts(4))
				.build();
		Mts7Card backend = EmulatedMts7CardReader.verifyOnBackend(onBackend, keys);
		assertTrue(backend.isVerifiedPrivateKeyPresent());
		assertTrue(backend.isVerifiedTrustChain());

		EmulatedMts7Card onDevice = EmulatedMts7Card.newBuilder(ecIssuer)
				.withSelectApplication(select -> select.empty())
				.withGetApplicationRelatedData(data -> data.inParts(4))
				.build();
		Mts7Card device = EmulatedMts7CardReader.verifyOnDevice(onDevice, keys, executor);
		assertTrue(device.isVerifiedPrivateKeyPresent());
		assertTrue(device.isVerifiedTrustChain());
	}

	@Test
	public void testCardWhichOnlySignsWhenAskedForTheExactLength() throws Exception {
		// the card says which Le to ask with, and the reader asks again
		EmulatedMts7Card onBackend = EmulatedMts7Card.newBuilder(ecIssuer)
				.withInternalAuthenticate(authenticate -> authenticate.exactLe())
				.build();
		Mts7Card backend = EmulatedMts7CardReader.verifyOnBackend(onBackend, keys);
		assertTrue(backend.isVerifiedPrivateKeyPresent());
		assertTrue(backend.isVerifiedTrustChain());

		EmulatedMts7Card onDevice = EmulatedMts7Card.newBuilder(ecIssuer)
				.withInternalAuthenticate(authenticate -> authenticate.exactLe())
				.build();
		Mts7Card device = EmulatedMts7CardReader.verifyOnDevice(onDevice, keys, executor);
		assertTrue(device.isVerifiedPrivateKeyPresent());
		assertTrue(device.isVerifiedTrustChain());
	}

	@Test
	public void testRsaCardWhichOnlySignsWhenAskedForTheExactLength() throws Exception {
		EmulatedMts7Card onBackend = EmulatedMts7Card.newBuilder(ecIssuer)
				.withKeyPair(rsaCardKeyPair)
				.withInternalAuthenticate(authenticate -> authenticate.exactLe())
				.build();
		Mts7Card backend = EmulatedMts7CardReader.verifyOnBackend(onBackend, keys);
		assertTrue(backend.isVerifiedPrivateKeyPresent());
		assertTrue(backend.isVerifiedTrustChain());

		EmulatedMts7Card onDevice = EmulatedMts7Card.newBuilder(ecIssuer)
				.withKeyPair(rsaCardKeyPair)
				.withInternalAuthenticate(authenticate -> authenticate.exactLe())
				.build();
		Mts7Card device = EmulatedMts7CardReader.verifyOnDevice(onDevice, keys, executor);
		assertTrue(device.isVerifiedPrivateKeyPresent());
		assertTrue(device.isVerifiedTrustChain());
	}

	@Test
	public void testCardWhichOnlySignsWhenAskedForTheExactLengthAndThenInParts() throws Exception {
		EmulatedMts7Card onBackend = EmulatedMts7Card.newBuilder(ecIssuer)
				.withInternalAuthenticate(authenticate -> authenticate.exactLe().inParts(20))
				.build();
		Mts7Card backend = EmulatedMts7CardReader.verifyOnBackend(onBackend, keys);
		assertTrue(backend.isVerifiedPrivateKeyPresent());
		assertTrue(backend.isVerifiedTrustChain());

		EmulatedMts7Card onDevice = EmulatedMts7Card.newBuilder(ecIssuer)
				.withInternalAuthenticate(authenticate -> authenticate.exactLe().inParts(20))
				.build();
		Mts7Card device = EmulatedMts7CardReader.verifyOnDevice(onDevice, keys, executor);
		assertTrue(device.isVerifiedPrivateKeyPresent());
		assertTrue(device.isVerifiedTrustChain());
	}

	// the length encoding of the array of the Issuer Signed Ticket Bundle: the issuer signs the array in the same representation (MTS1 section 2.3). The
	// emulator encodes both itself, and the library verifies them.

	@Test
	public void testArrayLengthInTwoBytes() throws Exception {
		EmulatedMts7Card onBackend = EmulatedMts7Card.newBuilder(ecIssuer)
				.withArrayLengthEncoding(CborArrayLengthEncoding.TWO_BYTES)
				.build();
		Mts7Card backend = EmulatedMts7CardReader.verifyOnBackend(onBackend, keys);
		assertTrue(backend.isVerifiedPrivateKeyPresent());
		assertTrue(backend.isVerifiedTrustChain());

		EmulatedMts7Card onDevice = EmulatedMts7Card.newBuilder(ecIssuer)
				.withArrayLengthEncoding(CborArrayLengthEncoding.TWO_BYTES)
				.build();
		Mts7Card device = EmulatedMts7CardReader.verifyOnDevice(onDevice, keys, executor);
		assertTrue(device.isVerifiedPrivateKeyPresent());
		assertTrue(device.isVerifiedTrustChain());
	}

	@Test
	public void testArrayLengthInThreeBytes() throws Exception {
		EmulatedMts7Card onBackend = EmulatedMts7Card.newBuilder(ecIssuer)
				.withArrayLengthEncoding(CborArrayLengthEncoding.THREE_BYTES)
				.build();
		Mts7Card backend = EmulatedMts7CardReader.verifyOnBackend(onBackend, keys);
		assertTrue(backend.isVerifiedPrivateKeyPresent());
		assertTrue(backend.isVerifiedTrustChain());

		EmulatedMts7Card onDevice = EmulatedMts7Card.newBuilder(ecIssuer)
				.withArrayLengthEncoding(CborArrayLengthEncoding.THREE_BYTES)
				.build();
		Mts7Card device = EmulatedMts7CardReader.verifyOnDevice(onDevice, keys, executor);
		assertTrue(device.isVerifiedPrivateKeyPresent());
		assertTrue(device.isVerifiedTrustChain());
	}

	@Test
	public void testArrayOfIndefiniteLength() throws Exception {
		EmulatedMts7Card onBackend = EmulatedMts7Card.newBuilder(ecIssuer)
				.withArrayLengthEncoding(CborArrayLengthEncoding.INDEFINITE_LENGTH)
				.build();
		Mts7Card backend = EmulatedMts7CardReader.verifyOnBackend(onBackend, keys);
		assertTrue(backend.isVerifiedPrivateKeyPresent());
		assertTrue(backend.isVerifiedTrustChain());

		EmulatedMts7Card onDevice = EmulatedMts7Card.newBuilder(ecIssuer)
				.withArrayLengthEncoding(CborArrayLengthEncoding.INDEFINITE_LENGTH)
				.build();
		Mts7Card device = EmulatedMts7CardReader.verifyOnDevice(onDevice, keys, executor);
		assertTrue(device.isVerifiedPrivateKeyPresent());
		assertTrue(device.isVerifiedTrustChain());
	}

	@Test
	public void testArrayOfIndefiniteLengthFromRsaIssuer() throws Exception {
		EmulatedMts7Card onBackend = EmulatedMts7Card.newBuilder(rsaIssuer)
				.withArrayLengthEncoding(CborArrayLengthEncoding.INDEFINITE_LENGTH)
				.build();
		Mts7Card backend = EmulatedMts7CardReader.verifyOnBackend(onBackend, keys);
		assertTrue(backend.isVerifiedPrivateKeyPresent());
		assertTrue(backend.isVerifiedTrustChain());

		EmulatedMts7Card onDevice = EmulatedMts7Card.newBuilder(rsaIssuer)
				.withArrayLengthEncoding(CborArrayLengthEncoding.INDEFINITE_LENGTH)
				.build();
		Mts7Card device = EmulatedMts7CardReader.verifyOnDevice(onDevice, keys, executor);
		assertTrue(device.isVerifiedPrivateKeyPresent());
		assertTrue(device.isVerifiedTrustChain());
	}

	// what a card answers instead of what the reader asked for

	@Test
	public void testNoMobileTicketBundle() throws Exception {
		// 6A88 (referenced data not found) to GET NEXT DATA: a card without an MTB, although it must have one
		EmulatedMts7Card onBackend = EmulatedMts7Card.newBuilder(ecIssuer)
				.withGetMobileTicketBundle(mtb -> mtb.statusWord(0x6A88))
				.build();
		assertThatRead(() -> EmulatedMts7CardReader.verifyOnBackend(onBackend, keys))
				.blamesTheCardWith(UnexpectedCardResponseException.class);

		EmulatedMts7Card onDevice = EmulatedMts7Card.newBuilder(ecIssuer)
				.withGetMobileTicketBundle(mtb -> mtb.statusWord(0x6A88))
				.build();
		assertThatRead(() -> EmulatedMts7CardReader.verifyOnDevice(onDevice, keys, executor))
				.blamesTheCardWith(UnexpectedCardResponseException.class);
	}

	@Test
	public void testConditionsOfUseNotSatisfiedToInternalAuthenticate() throws Exception {
		// 6985
		EmulatedMts7Card onBackend = EmulatedMts7Card.newBuilder(ecIssuer)
				.withInternalAuthenticate(authenticate -> authenticate.statusWord(0x6985))
				.build();
		assertThatRead(() -> EmulatedMts7CardReader.verifyOnBackend(onBackend, keys))
				.blamesTheCardWith(UnexpectedCardResponseException.class);

		EmulatedMts7Card onDevice = EmulatedMts7Card.newBuilder(ecIssuer)
				.withInternalAuthenticate(authenticate -> authenticate.statusWord(0x6985))
				.build();
		assertThatRead(() -> EmulatedMts7CardReader.verifyOnDevice(onDevice, keys, executor))
				.blamesTheCardWith(UnexpectedCardResponseException.class);
	}

	@Test
	public void testFileNotFoundToSelectApplication() throws Exception {
		// 6A82
		EmulatedMts7Card onBackend = EmulatedMts7Card.newBuilder(ecIssuer)
				.withSelectApplication(select -> select.statusWord(0x6A82))
				.build();
		assertThatRead(() -> EmulatedMts7CardReader.verifyOnBackend(onBackend, keys))
				.blamesTheCardWith(UnableToSelectApplicationException.class);

		EmulatedMts7Card onDevice = EmulatedMts7Card.newBuilder(ecIssuer)
				.withSelectApplication(select -> select.statusWord(0x6A82))
				.build();
		assertThatRead(() -> EmulatedMts7CardReader.verifyOnDevice(onDevice, keys, executor))
				.blamesTheCardWith(UnableToSelectApplicationException.class);
	}

	@Test
	public void testNoApplicationRelatedData() throws Exception {
		// 6A88 to GET DATA of the application-related data
		EmulatedMts7Card onBackend = EmulatedMts7Card.newBuilder(ecIssuer)
				.withSelectApplication(select -> select.empty())
				.withGetApplicationRelatedData(data -> data.statusWord(0x6A88))
				.build();
		assertThatRead(() -> EmulatedMts7CardReader.verifyOnBackend(onBackend, keys))
				.blamesTheCardWith(UnexpectedCardResponseException.class);

		EmulatedMts7Card onDevice = EmulatedMts7Card.newBuilder(ecIssuer)
				.withSelectApplication(select -> select.empty())
				.withGetApplicationRelatedData(data -> data.statusWord(0x6A88))
				.build();
		assertThatRead(() -> EmulatedMts7CardReader.verifyOnDevice(onDevice, keys, executor))
				.blamesTheCardWith(UnexpectedCardResponseException.class);
	}

	@Test
	public void testSelectApplicationResponseWithoutStatusWord() throws Exception {
		// a single byte is what the card sent, so the card is to blame
		EmulatedMts7Card onBackend = EmulatedMts7Card.newBuilder(ecIssuer)
				.withSelectApplication(select -> select.withoutStatusWord())
				.build();
		assertThatRead(() -> EmulatedMts7CardReader.verifyOnBackend(onBackend, keys))
				.blamesTheCardWith(UnableToSelectApplicationException.class);

		EmulatedMts7Card onDevice = EmulatedMts7Card.newBuilder(ecIssuer)
				.withSelectApplication(select -> select.withoutStatusWord())
				.build();
		assertThatRead(() -> EmulatedMts7CardReader.verifyOnDevice(onDevice, keys, executor))
				.blamesTheCardWith(UnableToSelectApplicationException.class);
	}

	@Test
	public void testApplicationRelatedDataWithoutStatusWord() throws Exception {
		EmulatedMts7Card onBackend = EmulatedMts7Card.newBuilder(ecIssuer)
				.withSelectApplication(select -> select.empty())
				.withGetApplicationRelatedData(data -> data.withoutStatusWord())
				.build();
		assertThatRead(() -> EmulatedMts7CardReader.verifyOnBackend(onBackend, keys))
				.blamesTheCardWith(UnexpectedCardResponseException.class);

		EmulatedMts7Card onDevice = EmulatedMts7Card.newBuilder(ecIssuer)
				.withSelectApplication(select -> select.empty())
				.withGetApplicationRelatedData(data -> data.withoutStatusWord())
				.build();
		assertThatRead(() -> EmulatedMts7CardReader.verifyOnDevice(onDevice, keys, executor))
				.blamesTheCardWith(UnexpectedCardResponseException.class);
	}

	@Test
	public void testMobileTicketBundleWithoutStatusWord() throws Exception {
		EmulatedMts7Card onBackend = EmulatedMts7Card.newBuilder(ecIssuer)
				.withGetMobileTicketBundle(mtb -> mtb.withoutStatusWord())
				.build();
		assertThatRead(() -> EmulatedMts7CardReader.verifyOnBackend(onBackend, keys))
				.blamesTheCardWith(UnexpectedCardResponseException.class);

		EmulatedMts7Card onDevice = EmulatedMts7Card.newBuilder(ecIssuer)
				.withGetMobileTicketBundle(mtb -> mtb.withoutStatusWord())
				.build();
		assertThatRead(() -> EmulatedMts7CardReader.verifyOnDevice(onDevice, keys, executor))
				.blamesTheCardWith(UnexpectedCardResponseException.class);
	}

	@Test
	public void testSignatureWithoutStatusWord() throws Exception {
		EmulatedMts7Card onBackend = EmulatedMts7Card.newBuilder(ecIssuer)
				.withInternalAuthenticate(authenticate -> authenticate.withoutStatusWord())
				.build();
		assertThatRead(() -> EmulatedMts7CardReader.verifyOnBackend(onBackend, keys))
				.blamesTheCardWith(UnexpectedCardResponseException.class);

		EmulatedMts7Card onDevice = EmulatedMts7Card.newBuilder(ecIssuer)
				.withInternalAuthenticate(authenticate -> authenticate.withoutStatusWord())
				.build();
		assertThatRead(() -> EmulatedMts7CardReader.verifyOnDevice(onDevice, keys, executor))
				.blamesTheCardWith(UnexpectedCardResponseException.class);
	}

	@Test
	public void testTooManyPartsIsCardProblem() throws Exception {
		// the reader gives up after 256 GET RESPONSE commands: the MTB of an RSA card, a byte at a time, takes more
		EmulatedMts7Card onBackend = EmulatedMts7Card.newBuilder(ecIssuer)
				.withKeyPair(rsaCardKeyPair)
				.withGetMobileTicketBundle(mtb -> mtb.inParts(1))
				.build();
		assertThatRead(() -> EmulatedMts7CardReader.verifyOnBackend(onBackend, keys))
				.blamesTheCardWith(UnexpectedCardResponseException.class);

		EmulatedMts7Card onDevice = EmulatedMts7Card.newBuilder(ecIssuer)
				.withKeyPair(rsaCardKeyPair)
				.withGetMobileTicketBundle(mtb -> mtb.inParts(1))
				.build();
		assertThatRead(() -> EmulatedMts7CardReader.verifyOnDevice(onDevice, keys, executor))
				.blamesTheCardWith(UnexpectedCardResponseException.class);
	}

	@Test
	public void testEndlessDataIsCardProblem() throws Exception {
		// the card keeps returning 200 bytes of data, and that there is more: the reader gives up, also when what it gets looks like a response
		EmulatedMts7Card onBackend = EmulatedMts7Card.newBuilder(ecIssuer)
				.withGetMobileTicketBundle(mtb -> mtb.endless(200))
				.build();
		assertThatRead(() -> EmulatedMts7CardReader.verifyOnBackend(onBackend, keys))
				.blamesTheCardWith(UnexpectedCardResponseException.class);

		EmulatedMts7Card onDevice = EmulatedMts7Card.newBuilder(ecIssuer)
				.withGetMobileTicketBundle(mtb -> mtb.endless(200))
				.build();
		assertThatRead(() -> EmulatedMts7CardReader.verifyOnDevice(onDevice, keys, executor))
				.blamesTheCardWith(UnexpectedCardResponseException.class);
	}

	// certificates which the other tests do not have

	@Test
	public void testClonedRsaCard() throws Exception {
		// the certificate of a card with an RSA key, without its private key
		EmulatedMts7Card onBackend = EmulatedMts7Card.newBuilder(ecIssuer)
				.withKeyPair(rsaCardKeyPair)
				.withInternalAuthenticate(authenticate -> authenticate.cloned())
				.build();
		assertThatRead(() -> EmulatedMts7CardReader.verifyOnBackend(onBackend, keys))
				.blamesTheCardWith(KeyPairInvalidCardMts7Exception.class);

		EmulatedMts7Card onDevice = EmulatedMts7Card.newBuilder(ecIssuer)
				.withKeyPair(rsaCardKeyPair)
				.withInternalAuthenticate(authenticate -> authenticate.cloned())
				.build();
		assertThatRead(() -> EmulatedMts7CardReader.verifyOnDevice(onDevice, keys, executor))
				.blamesTheCardWith(KeyPairInvalidCardMts7Exception.class);
	}

	@Test
	public void testCertificateWithoutIssuerId() throws Exception {
		EmulatedMts7Card onBackend = EmulatedMts7Card.newBuilder(ecIssuer)
				.withIssuerId(null)
				.build();
		assertThatRead(() -> EmulatedMts7CardReader.verifyOnBackend(onBackend, keys))
				.blamesTheCardWith(InvalidCardMts7Exception.class);

		EmulatedMts7Card onDevice = EmulatedMts7Card.newBuilder(ecIssuer)
				.withIssuerId(null)
				.build();
		assertThatRead(() -> EmulatedMts7CardReader.verifyOnDevice(onDevice, keys, executor))
				.blamesTheCardWith(InvalidCardMts7Exception.class);
	}

	@Test
	public void testCertificateWithoutKeyId() throws Exception {
		EmulatedMts7Card onBackend = EmulatedMts7Card.newBuilder(ecIssuer)
				.withKeyId(null)
				.build();
		assertThatRead(() -> EmulatedMts7CardReader.verifyOnBackend(onBackend, keys))
				.blamesTheCardWith(InvalidCardMts7Exception.class);

		EmulatedMts7Card onDevice = EmulatedMts7Card.newBuilder(ecIssuer)
				.withKeyId(null)
				.build();
		assertThatRead(() -> EmulatedMts7CardReader.verifyOnDevice(onDevice, keys, executor))
				.blamesTheCardWith(InvalidCardMts7Exception.class);
	}

	@Test
	public void testShortApplicationIdentifier() throws Exception {
		// an application identifier which is too short for the participant identifier and the serial
		EmulatedMts7Card onBackend = EmulatedMts7Card.newBuilder(ecIssuer)
				.withApplicationIdentifier(new byte[] { (byte) 0xA0, 0x00, 0x00, 0x07, (byte) 0x81, 0x01, 0x01 })
				.build();
		assertThatRead(() -> EmulatedMts7CardReader.verifyOnBackend(onBackend, keys))
				.blamesTheCardWith(InvalidCardMts7Exception.class);

		EmulatedMts7Card onDevice = EmulatedMts7Card.newBuilder(ecIssuer)
				.withApplicationIdentifier(new byte[] { (byte) 0xA0, 0x00, 0x00, 0x07, (byte) 0x81, 0x01, 0x01 })
				.build();
		assertThatRead(() -> EmulatedMts7CardReader.verifyOnDevice(onDevice, keys, executor))
				.blamesTheCardWith(InvalidCardMts7Exception.class);
	}

	// what a verifier reads from the card

	@Test
	public void testWhatAVerifierReadsFromTheCard() throws Exception {
		EmulatedMts7Card onBackend = EmulatedMts7Card.newBuilder(ecIssuer)
				.withParticipantId(36)
				.withSerial(0x0114C5C31EBBL)
				.build();
		Mts7Card backend = EmulatedMts7CardReader.verifyOnBackend(onBackend, keys);
		assertEquals(36, backend.getParticipantIdentifier());
		assertArrayEquals(new byte[] { 0x00, 0x01, 0x14, (byte) 0xC5, (byte) 0xC3, 0x1E, (byte) 0xBB }, backend.getSerial());
		// the card says what a verifier is to find, so that a test need not have it as constants
		assertEquals(onBackend.getResources().getParticipantId(), backend.getParticipantIdentifier());
		assertArrayEquals(onBackend.getResources().getSerial(), backend.getSerial());

		EmulatedMts7Card onDevice = EmulatedMts7Card.newBuilder(ecIssuer)
				.withParticipantId(36)
				.withSerial(0x0114C5C31EBBL)
				.build();
		Mts7Card device = EmulatedMts7CardReader.verifyOnDevice(onDevice, keys, executor);
		assertEquals(36, device.getParticipantIdentifier());
		assertArrayEquals(onDevice.getResources().getSerial(), device.getSerial());
	}

	@Test
	public void testThumbprintOfAnEcCard() throws Exception {
		// the emulator works the thumbprint out on its own, and the library must find the same
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(ecIssuer).build();
		Mts7Card verified = EmulatedMts7CardReader.verifyOnBackend(card, keys);

		assertEquals(16, verified.getThumbprint().length);
		assertArrayEquals(card.getResources().getThumbprint(), verified.getThumbprint());
	}

	@Test
	public void testThumbprintOfAnRsaCard() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(ecIssuer)
				.withKeyPair(rsaCardKeyPair)
				.build();
		Mts7Card verified = EmulatedMts7CardReader.verifyOnBackend(card, keys);

		assertEquals(16, verified.getThumbprint().length);
		assertArrayEquals(card.getResources().getThumbprint(), verified.getThumbprint());
	}

	@Test
	public void testLifecycleStatus() throws Exception {
		// 5 is the operational state, of a card which is personalised
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(ecIssuer)
				.withLifecycleStatus(0x05)
				.build();
		Mts7Card verified = EmulatedMts7CardReader.verifyOnBackend(card, keys);

		assertEquals(LifecycleStatus.OPERATIONAL, verified.getLifeCycleStatus());
	}

	@Test
	public void testWithoutLifecycleStatus() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(ecIssuer)
				.withLifecycleStatus(null)
				.build();
		Mts7Card verified = EmulatedMts7CardReader.verifyOnBackend(card, keys);

		assertTrue(verified.isVerifiedTrustChain());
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
		assertTrue(EmulatedMts7CardReader.verifyOnBackend(extendedLength, keys).isVerifiedTrustChain());
		assertThat(extendedLength).hasResponsesWithinLengths();
		assertEquals(1026, extendedLength.getResources().getMaximumResponseApduLength());

		EmulatedMts7Card shortLength = EmulatedMts7Card.newBuilder(rsaIssuer)
				.withKeyPair(rsaCardKeyPair)
				.withExtendedLength(false)
				.withMaximumResponseLength(1024)
				.build();
		assertTrue(EmulatedMts7CardReader.verifyOnBackend(shortLength, keys).isVerifiedTrustChain());
		assertThat(shortLength).hasResponsesWithinLengths();
		// a short Le asks for at most 256 bytes
		assertEquals(258, shortLength.getResources().getMaximumResponseApduLength());

		EmulatedMts7Card smallParts = EmulatedMts7Card.newBuilder(rsaIssuer)
				.withKeyPair(rsaCardKeyPair)
				.withMaximumResponseLength(50)
				.build();
		assertTrue(EmulatedMts7CardReader.verifyOnBackend(smallParts, keys).isVerifiedTrustChain());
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

		assertTrue(EmulatedMts7CardReader.verifyOnBackend(card, keys).isVerifiedTrustChain());

		// ten bytes of data and the status word
		assertThat(card).hasLongestResponseOf(12);
	}

	@Test
	public void testCardWhichAsksForTheLengthOfItsSignature() throws Exception {
		// the card asks for another Le before it signs: 64 bytes for an EC key
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(ecIssuer)
				.withInternalAuthenticate(authenticate -> authenticate.retried())
				.build();

		assertTrue(EmulatedMts7CardReader.verifyOnBackend(card, keys).isVerifiedPrivateKeyPresent());
		assertThat(card).hasResponsesWithinLengths();
	}

	@Test
	public void testRsaCardWhichAsksForTheLengthOfItsSignature() throws Exception {
		// 256 bytes for an RSA key, which is a Le of 0
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(ecIssuer)
				.withKeyPair(rsaCardKeyPair)
				.withInternalAuthenticate(authenticate -> authenticate.retried())
				.build();

		assertTrue(EmulatedMts7CardReader.verifyOnBackend(card, keys).isVerifiedPrivateKeyPresent());
		assertThat(card).hasResponsesWithinLengths();
	}

	@Test
	public void testReaderStopsAskingACardWhichNeverFinishes() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(ecIssuer)
				.withGetMobileTicketBundle(mtb -> mtb.endless())
				.build();

		assertThatRead(() -> EmulatedMts7CardReader.verifyOnBackend(card, keys))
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
		Mts7Card verified = new VerifyMts7CardFactory(issuerKeys).create(third.read());
		assertTrue(verified.isVerifiedTrustChain());
	}

	// the card with a processor, which is given what is read while it is read

	@Test
	public void testProcessorWhichVerifiesTheTrustChain() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(ecIssuer).build();

		Mts7Card verified = EmulatedMts7CardReader.process(new VerifyTrustChainMts7ProcessorFactory(keys, executor).create(), card).waitForVerify(0);

		assertTrue(verified.isVerifiedPrivateKeyPresent());
		assertTrue(verified.isVerifiedTrustChain());
	}

	@Test
	public void testProcessorWhichVerifiesTheKeyPairOnly() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(ecIssuer).build();

		Mts7Card verified = EmulatedMts7CardReader.process(new VerifyKeyPairMts7ProcessorFactory(executor).create(), card).waitForVerify(0);

		assertTrue(verified.isVerifiedPrivateKeyPresent());
		assertFalse(verified.isVerifiedTrustChain());
	}

	@Test
	public void testProcessorWithForgedCard() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(ecIssuer)
				.withSigner(ecIssuer.impostor())
				.build();

		assertThatRead(() -> EmulatedMts7CardReader.process(new VerifyTrustChainMts7ProcessorFactory(keys, executor).create(), card).waitForVerify(0))
				.blamesTheCardWith(TrustChainInvalidCardMts7Exception.class);
	}

	// more certificates which the other tests do not have

	@Test
	public void testCertificateOfAnotherCard() throws Exception {
		// the card returns the certificate of another card of the same issuer, which it does not have the private key for
		byte[] other = EmulatedMts7Card.newBuilder(ecIssuer).build().getResources().getMobileTicketBundle();

		EmulatedMts7Card onBackend = EmulatedMts7Card.newBuilder(ecIssuer)
				.withGetMobileTicketBundle(mtb -> mtb.valid(other))
				.build();
		assertThatRead(() -> EmulatedMts7CardReader.verifyOnBackend(onBackend, keys))
				.blamesTheCardWith(KeyPairInvalidCardMts7Exception.class);

		EmulatedMts7Card onDevice = EmulatedMts7Card.newBuilder(ecIssuer)
				.withGetMobileTicketBundle(mtb -> mtb.valid(other))
				.build();
		assertThatRead(() -> EmulatedMts7CardReader.verifyOnDevice(onDevice, keys, executor))
				.blamesTheCardWith(KeyPairInvalidCardMts7Exception.class);
	}

	@Test
	public void testRsaKeyWhichIsNotOf2048Bits() throws Exception {
		// MTS7 has RSA keys of 2048 bits. The certificate names a modulus of 1024 bits; no such key is made, as the key of the card is rejected before
		// anything is verified with it.
		TokenPublicKey shortKey = new TokenPublicKey();
		shortKey.setKty("RSA");
		shortKey.setN(EmulatedMts7CardIssuer.toBase64Url(BigInteger.ONE.shiftLeft(1023).add(BigInteger.ONE), 0));
		shortKey.setE(EmulatedMts7CardIssuer.toBase64Url(BigInteger.valueOf(65537), 0));

		EmulatedMts7Card onBackend = EmulatedMts7Card.newBuilder(ecIssuer)
				.withTokenPublicKey(shortKey)
				.build();
		assertThatRead(() -> EmulatedMts7CardReader.verifyOnBackend(onBackend, keys))
				.blamesTheCardWith(NonCompliantIccKeyInvalidCardMts7Exception.class);

		EmulatedMts7Card onDevice = EmulatedMts7Card.newBuilder(ecIssuer)
				.withTokenPublicKey(shortKey)
				.build();
		assertThatRead(() -> EmulatedMts7CardReader.verifyOnDevice(onDevice, keys, executor))
				.blamesTheCardWith(NonCompliantIccKeyInvalidCardMts7Exception.class);
	}

	@Test
	public void testMajorVersionOf23Bytes() throws Exception {
		// the longest text which has its length in its first byte
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(ecIssuer)
				.withMajorVersion("12345678901234567890123")
				.build();

		assertThatRead(() -> EmulatedMts7CardReader.verifyOnBackend(card, keys))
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

		assertThatRead(() -> EmulatedMts7CardReader.verifyOnBackend(card, keys))
				.blamesTheCardWith(InvalidCardMts7Exception.class)
				.hasMessageContaining("Major version 123456789012345678901234 ");
	}

	@Test
	public void testMajorVersionWithCharactersOfSeveralBytes() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(ecIssuer)
				.withMajorVersion("version with æøå, which is more bytes than characters")
				.build();

		assertThatRead(() -> EmulatedMts7CardReader.verifyOnBackend(card, keys))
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
		exchanges.transceive(Mts7ApduExchangesFactory.SELECT_BOB_COMMAND);
		exchanges.transceive(Mts7ApduExchangesFactory.GET_NEXT_DATA_COMMAND);
		assertEquals(2, exchanges.getExchanges().size());

		assertThrows(ReaderMts7Exception.class, () -> new Mts7ApduPayloadsFactory().createCard(exchanges));
		assertThrows(ReaderMts7Exception.class, () -> new VerifyMts7CardFactory(keys).create(exchanges));
	}

	@Test
	public void testReadWithApplicationRelatedDataAndWithoutSignatureIsBlamedOnTheReader() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(ecIssuer)
				.withSigner(ecIssuer.impostor())
				.withSelectApplication(select -> select.empty())
				.build();

		DefaultMts7Exchange exchanges = new DefaultMts7Exchange(card);
		exchanges.transceive(Mts7ApduExchangesFactory.SELECT_BOB_COMMAND);
		exchanges.transceive(Mts7ApduExchangesFactory.GET_APPLICATION_RELATED_DATA_COMMAND);
		exchanges.transceive(Mts7ApduExchangesFactory.GET_NEXT_DATA_COMMAND);
		assertEquals(3, exchanges.getExchanges().size());

		assertThrows(ReaderMts7Exception.class, () -> new Mts7ApduPayloadsFactory().createCard(exchanges));
		assertThrows(ReaderMts7Exception.class, () -> new VerifyMts7CardFactory(keys).create(exchanges));
	}
}
