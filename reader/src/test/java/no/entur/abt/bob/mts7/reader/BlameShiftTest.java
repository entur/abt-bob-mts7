package no.entur.abt.bob.mts7.reader;

import static no.entur.abt.bob.mts7.test.emulator.EmulatedMts7CardAssertions.assertThatRead;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import no.entur.abt.bob.mts7.api.InvalidCardMts7Exception;
import no.entur.abt.bob.mts7.api.UnableToSelectApplicationException;
import no.entur.abt.bob.mts7.api.UnexpectedCardResponseException;
import no.entur.abt.bob.mts7.core.Mts7Card;
import no.entur.abt.bob.mts7.core.exception.KeyPairInvalidCardMts7Exception;
import no.entur.abt.bob.mts7.core.pki.ParticipantPublicKeys;
import no.entur.abt.bob.mts7.test.emulator.EmulatedMts7Card;
import no.entur.abt.bob.mts7.test.emulator.EmulatedMts7CardIssuer;

/**
 * A card which is not valid must not get the reader or the verifier blamed for that: cards which make the reader fail where they can, read on the device,
 * which verifies the card while it is read.
 * <p>
 * The cards are emulated cards, so that what a card does is said by name. Each card has a valid certificate, unless the test says otherwise.
 */

public class BlameShiftTest extends AbstractExecutorTest {

	private static EmulatedMts7CardIssuer issuer;
	private static ParticipantPublicKeys keys;

	@BeforeAll
	public static void createIssuer() throws Exception {
		issuer = EmulatedMts7CardIssuer.ec(10, "10:1");
		keys = ParticipantPublicKeys.newBuilder()
				.withParticipant(issuer.toParticipantMetadata())
				.build();
	}

	// a valid card, also when it asks for other lengths and then accepts them

	@Test
	public void testValidCardIsVerified() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer).build();

		Mts7Card verified = EmulatedMts7CardReader.verifyOnDevice(card, keys, executor);

		assertTrue(verified.isVerifiedPrivateKeyPresent());
		assertTrue(verified.isVerifiedTrustChain());
	}

	@Test
	public void testCardWhichRejectsTheFirstLengthOfItsMobileTicketBundleIsVerified() throws Exception {
		// 6700 (wrong length) to the first command, and the MTB when the reader asks again
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withGetMobileTicketBundle(mtb -> mtb.retried())
				.build();

		Mts7Card verified = EmulatedMts7CardReader.verifyOnDevice(card, keys, executor);

		assertTrue(verified.isVerifiedPrivateKeyPresent());
		assertTrue(verified.isVerifiedTrustChain());
	}

	@Test
	public void testCardWhichAsksForAnotherLeForItsSignatureIsVerified() throws Exception {
		// 6C40 to the first command, and the signature when the reader asks again with that Le
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withInternalAuthenticate(authenticate -> authenticate.retried())
				.build();

		Mts7Card verified = EmulatedMts7CardReader.verifyOnDevice(card, keys, executor);

		assertTrue(verified.isVerifiedPrivateKeyPresent());
		assertTrue(verified.isVerifiedTrustChain());
	}

	// the Mobile Ticket Bundle

	@Test
	public void testMobileTicketBundleWhichIsNullIsCardProblem() throws Exception {
		// CBOR null
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withGetMobileTicketBundle(mtb -> mtb.nullBundle())
				.build();

		assertThatRead(() -> EmulatedMts7CardReader.verifyOnDevice(card, keys, executor))
				.blamesTheCardWith(InvalidCardMts7Exception.class);
	}

	@Test
	public void testCardWhichRejectsEveryLengthOfItsMobileTicketBundleIsToBlame() throws Exception {
		// wrong length to every length
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withGetMobileTicketBundle(mtb -> mtb.wrongLength())
				.build();

		assertThatRead(() -> EmulatedMts7CardReader.verifyOnDevice(card, keys, executor))
				.blamesTheCardWith(UnexpectedCardResponseException.class);
	}

	@Test
	public void testCardWhichDoesNotReturnTheRestOfItsMobileTicketBundleIsToBlame() throws Exception {
		// the first 100 bytes, and that there is more, but not with any length of GET RESPONSE
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withGetMobileTicketBundle(mtb -> mtb.incomplete(100))
				.build();

		assertThatRead(() -> EmulatedMts7CardReader.verifyOnDevice(card, keys, executor))
				.blamesTheCardWith(UnexpectedCardResponseException.class);
	}

	@Test
	public void testCardWhichRejectsTheLeItAskedForItsMobileTicketBundleWithIsToBlame() throws Exception {
		// wrong length to the Le which the card asked for
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withGetMobileTicketBundle(mtb -> mtb.wrongLe())
				.build();

		assertThatRead(() -> EmulatedMts7CardReader.verifyOnDevice(card, keys, executor))
				.blamesTheCardWith(UnexpectedCardResponseException.class);
	}

	// the signature: as a cloned card would, to get around door 3

	@Test
	public void testCardWhoseSignatureNeverComesIsToBlame() throws Exception {
		// there is more, but not with any length of GET RESPONSE
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withInternalAuthenticate(authenticate -> authenticate.incomplete())
				.build();

		assertThatRead(() -> EmulatedMts7CardReader.verifyOnDevice(card, keys, executor))
				.blamesTheCardWith(UnexpectedCardResponseException.class);
	}

	@Test
	public void testCardWhichAsksForALeForTheRestOfItsSignatureAndRejectsItIsToBlame() throws Exception {
		// there is more, another Le for GET RESPONSE, and then wrong length
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withInternalAuthenticate(authenticate -> authenticate.incompleteAskingForLe())
				.build();

		assertThatRead(() -> EmulatedMts7CardReader.verifyOnDevice(card, keys, executor))
				.blamesTheCardWith(UnexpectedCardResponseException.class);
	}

	@Test
	public void testCardWhichRejectsTheLeItAskedForItsSignatureWithIsToBlame() throws Exception {
		// wrong length to the Le which the card asked for
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withInternalAuthenticate(authenticate -> authenticate.wrongLe())
				.build();

		assertThatRead(() -> EmulatedMts7CardReader.verifyOnDevice(card, keys, executor))
				.blamesTheCardWith(UnexpectedCardResponseException.class);
	}

	@Test
	public void testCardWhichAsksForAnotherLeForItsSignatureEveryTimeIsToBlame() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withInternalAuthenticate(authenticate -> authenticate.alwaysWrongLe())
				.build();

		assertThatRead(() -> EmulatedMts7CardReader.verifyOnDevice(card, keys, executor))
				.blamesTheCardWith(UnexpectedCardResponseException.class);
	}

	@Test
	public void testSignatureWhichIsNotOneIsCardProblem() throws Exception {
		// success, without a signature
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withInternalAuthenticate(authenticate -> authenticate.empty())
				.build();

		assertThatRead(() -> EmulatedMts7CardReader.verifyOnDevice(card, keys, executor))
				.blamesTheCardWith(KeyPairInvalidCardMts7Exception.class);
	}

	// the application-related data, which the reader asks for when the select application response does not have it

	@Test
	public void testCardWhichRejectsEveryLengthOfItsApplicationRelatedDataIsToBlame() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withSelectApplication(select -> select.empty())
				.withGetApplicationRelatedData(data -> data.wrongLength())
				.build();

		assertThatRead(() -> EmulatedMts7CardReader.verifyOnDevice(card, keys, executor))
				.blamesTheCardWith(UnexpectedCardResponseException.class);
	}

	@Test
	public void testCardWhichDoesNotReturnTheRestOfItsApplicationRelatedDataIsToBlame() throws Exception {
		// there is more, but not with any length of GET RESPONSE
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withSelectApplication(select -> select.empty())
				.withGetApplicationRelatedData(data -> data.incomplete())
				.build();

		assertThatRead(() -> EmulatedMts7CardReader.verifyOnDevice(card, keys, executor))
				.blamesTheCardWith(UnexpectedCardResponseException.class);
	}

	// the select application response: only the application-related data is needed from it, which the card also returns to GET DATA

	@Test
	public void testSelectApplicationResponseWhichIsNotWellFormedIsMadeUpForByGetData() throws Exception {
		// a File Management Data template which is followed by half a data object
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withSelectApplication(select -> select.response(new byte[] { 0x64, 0x00, (byte) 0x80, (byte) 0x90, 0x00 }))
				.build();

		Mts7Card verified = EmulatedMts7CardReader.verifyOnDevice(card, keys, executor);

		assertTrue(verified.isVerifiedPrivateKeyPresent());
		assertTrue(verified.isVerifiedTrustChain());
	}

	@Test
	public void testSelectApplicationResponseWhichIsCutShortIsMadeUpForByGetData() throws Exception {
		// a File Management Data template of two bytes, with application-related data which says that it has five
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withSelectApplication(select -> select.response(new byte[] { 0x64, 0x02, 0x6E, 0x05, (byte) 0x90, 0x00 }))
				.build();

		Mts7Card verified = EmulatedMts7CardReader.verifyOnDevice(card, keys, executor);

		assertTrue(verified.isVerifiedPrivateKeyPresent());
		assertTrue(verified.isVerifiedTrustChain());
	}

	@Test
	public void testCardWhichDoesNotReturnTheRestOfItsSelectApplicationResponseIsVerified() throws Exception {
		// there is more, but not with any length of GET RESPONSE: the card returns its application-related data to GET DATA
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withSelectApplication(select -> select.incomplete())
				.build();

		Mts7Card verified = EmulatedMts7CardReader.verifyOnDevice(card, keys, executor);

		assertTrue(verified.isVerifiedPrivateKeyPresent());
		assertTrue(verified.isVerifiedTrustChain());
	}

	@Test
	public void testCardWhichReturnsNeitherTheRestOfItsSelectApplicationResponseNorItsApplicationRelatedDataIsToBlame() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withSelectApplication(select -> select.incomplete())
				.withGetApplicationRelatedData(data -> data.wrongLength())
				.build();

		assertThatRead(() -> EmulatedMts7CardReader.verifyOnDevice(card, keys, executor))
				.blamesTheCardWith(UnexpectedCardResponseException.class);
	}

	@Test
	public void testCardWhichRejectsTheLeItAskedForSelectApplicationWithIsToBlame() throws Exception {
		// wrong length to the Le which the card asked for
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withSelectApplication(select -> select.wrongLe())
				.build();

		assertThatRead(() -> EmulatedMts7CardReader.verifyOnDevice(card, keys, executor))
				.blamesTheCardWith(UnableToSelectApplicationException.class);
	}

	// a card which stops responding

	@Test
	public void testValidCardWhichStopsRespondingAtItsMobileTicketBundleIsNotToBlame() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withGetMobileTicketBundle(mtb -> mtb.lost())
				.build();

		assertThatRead(() -> EmulatedMts7CardReader.verifyOnDevice(card, keys, executor)).isLost();
	}

	@Test
	public void testValidCardWhichStopsRespondingAtItsSignatureIsNotToBlame() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withInternalAuthenticate(authenticate -> authenticate.lost())
				.build();

		assertThatRead(() -> EmulatedMts7CardReader.verifyOnDevice(card, keys, executor)).isLost();
	}

	@Test
	public void testCardWithoutApplicationIdentifierIsToBlameAlsoWhenItStopsRespondingAtItsMobileTicketBundle() throws Exception {
		// application-related data without an application identifier, which the card cannot make up for, whatever it does after it
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withSelectApplication(select -> select.withoutApplicationIdentifier())
				.withGetMobileTicketBundle(mtb -> mtb.lost())
				.build();

		assertThatRead(() -> EmulatedMts7CardReader.verifyOnDevice(card, keys, executor))
				.blamesTheCardWith(InvalidCardMts7Exception.class)
				.hasSuppressedLost();
	}

	@Test
	public void testCardWithoutApplicationIdentifierIsToBlameAlsoWhenItStopsRespondingAtItsSignature() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withSelectApplication(select -> select.withoutApplicationIdentifier())
				.withInternalAuthenticate(authenticate -> authenticate.lost())
				.build();

		assertThatRead(() -> EmulatedMts7CardReader.verifyOnDevice(card, keys, executor))
				.blamesTheCardWith(InvalidCardMts7Exception.class)
				.hasSuppressedLost();
	}
}
