package no.entur.abt.bob.mts7.reader;

import static no.entur.abt.bob.mts7.test.emulator.EmulatedMts7CardAssertions.assertThatRead;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import no.entur.abt.bob.mts7.api.UnexpectedCardResponseException;
import no.entur.abt.bob.mts7.core.Mts7Card;
import no.entur.abt.bob.mts7.core.exception.KeyPairInvalidCardMts7Exception;
import no.entur.abt.bob.mts7.core.exception.NonCompliantIccKeyInvalidCardMts7Exception;
import no.entur.abt.bob.mts7.core.exception.TrustChainInvalidCardMts7Exception;
import no.entur.abt.bob.mts7.core.pki.ParticipantPublicKeys;
import no.entur.abt.bob.mts7.test.emulator.EmulatedMts7Card;
import no.entur.abt.bob.mts7.test.emulator.EmulatedMts7CardIssuer;

/**
 * Cards which are not valid, and which also sabotage the reading: what is wrong with the card, combined with what it does to the reader.
 * <p>
 * A card which is not valid must not get away with it by making the reading fail. The certificate is checked first, so a card whose certificate is not valid
 * is to blame for that whatever it does when it is asked to sign. And a card must not be blamed for what could not be known: a card which stops responding
 * before anything shows that it is not valid is a card which could not be read.
 * <p>
 * Each card is read on the backend, where everything is read first and then verified, and on the device, where the card is verified while it is read. The
 * example module has each sabotage on a card which is otherwise valid.
 */

public class EmulatedMts7CardSabotageTest extends AbstractExecutorTest {

	private static EmulatedMts7CardIssuer issuer;
	private static ParticipantPublicKeys keys;

	@BeforeAll
	public static void createIssuer() throws Exception {
		issuer = EmulatedMts7CardIssuer.ec(10, "10:1");
		keys = ParticipantPublicKeys.newBuilder()
				.withParticipant(issuer.toParticipantMetadata())
				.build();
	}

	// the certificate is checked before the signature

	@Test
	public void testForgedCardWhichReturnsNoSignatureIsToBlameForItsCertificate() throws Exception {
		EmulatedMts7Card onBackend = EmulatedMts7Card.newBuilder(issuer)
				.withSigner(issuer.impostor())
				.withInternalAuthenticate(authenticate -> authenticate.empty())
				.build();
		assertThatRead(() -> EmulatedMts7CardReader.verifyOnBackend(onBackend, keys))
				.blamesTheCardWith(TrustChainInvalidCardMts7Exception.class);

		EmulatedMts7Card onDevice = EmulatedMts7Card.newBuilder(issuer)
				.withSigner(issuer.impostor())
				.withInternalAuthenticate(authenticate -> authenticate.empty())
				.build();
		assertThatRead(() -> EmulatedMts7CardReader.verifyOnDevice(onDevice, keys, executor))
				.blamesTheCardWith(TrustChainInvalidCardMts7Exception.class);
	}

	@Test
	public void testCardWithKeyWhichIsNotAsSpecifiedAndNoSignatureIsToBlameForItsCertificate() throws Exception {
		EmulatedMts7Card onBackend = EmulatedMts7Card.newBuilder(issuer)
				.withCurve("P-384")
				.withInternalAuthenticate(authenticate -> authenticate.empty())
				.build();
		assertThatRead(() -> EmulatedMts7CardReader.verifyOnBackend(onBackend, keys))
				.blamesTheCardWith(NonCompliantIccKeyInvalidCardMts7Exception.class);

		EmulatedMts7Card onDevice = EmulatedMts7Card.newBuilder(issuer)
				.withCurve("P-384")
				.withInternalAuthenticate(authenticate -> authenticate.empty())
				.build();
		assertThatRead(() -> EmulatedMts7CardReader.verifyOnDevice(onDevice, keys, executor))
				.blamesTheCardWith(NonCompliantIccKeyInvalidCardMts7Exception.class);
	}

	// a card which answers the reader with something else than its signature is to blame for that answer

	@Test
	public void testForgedCardWhichRejectsEveryLengthOfItsSignatureIsToBlameForThat() throws Exception {
		// the reader does not get as far as the verifier: the card is to blame, but not as forged
		EmulatedMts7Card onBackend = EmulatedMts7Card.newBuilder(issuer)
				.withSigner(issuer.impostor())
				.withInternalAuthenticate(authenticate -> authenticate.wrongLength())
				.build();
		assertThatRead(() -> EmulatedMts7CardReader.verifyOnBackend(onBackend, keys))
				.blamesTheCardWith(UnexpectedCardResponseException.class);

		EmulatedMts7Card onDevice = EmulatedMts7Card.newBuilder(issuer)
				.withSigner(issuer.impostor())
				.withInternalAuthenticate(authenticate -> authenticate.wrongLength())
				.build();
		assertThatRead(() -> EmulatedMts7CardReader.verifyOnDevice(onDevice, keys, executor))
				.blamesTheCardWith(UnexpectedCardResponseException.class);
	}

	@Test
	public void testForgedCardWhoseSignatureNeverComesIsToBlameForThat() throws Exception {
		EmulatedMts7Card onBackend = EmulatedMts7Card.newBuilder(issuer)
				.withSigner(issuer.impostor())
				.withInternalAuthenticate(authenticate -> authenticate.incomplete())
				.build();
		assertThatRead(() -> EmulatedMts7CardReader.verifyOnBackend(onBackend, keys))
				.blamesTheCardWith(UnexpectedCardResponseException.class);

		EmulatedMts7Card onDevice = EmulatedMts7Card.newBuilder(issuer)
				.withSigner(issuer.impostor())
				.withInternalAuthenticate(authenticate -> authenticate.incomplete())
				.build();
		assertThatRead(() -> EmulatedMts7CardReader.verifyOnDevice(onDevice, keys, executor))
				.blamesTheCardWith(UnexpectedCardResponseException.class);
	}

	// a card which stops responding

	@Test
	public void testForgedCardWhichStopsRespondingBeforeItsCertificateIsReadIsNotToBlame() throws Exception {
		// a card without extended length, which returns its MTB in parts of 50 bytes, and stops responding at the second GET RESPONSE: nothing
		// which was read shows that it is forged
		EmulatedMts7Card onBackend = EmulatedMts7Card.newBuilder(issuer)
				.withSigner(issuer.impostor())
				.withExtendedLength(false)
				.withMaximumResponseLength(50)
				.withGetMobileTicketBundle(mtb -> mtb.lostInTheMiddle(2))
				.build();
		assertThatRead(() -> EmulatedMts7CardReader.verifyOnBackend(onBackend, keys)).isLost();

		EmulatedMts7Card onDevice = EmulatedMts7Card.newBuilder(issuer)
				.withSigner(issuer.impostor())
				.withExtendedLength(false)
				.withMaximumResponseLength(50)
				.withGetMobileTicketBundle(mtb -> mtb.lostInTheMiddle(2))
				.build();
		assertThatRead(() -> EmulatedMts7CardReader.verifyOnDevice(onDevice, keys, executor)).isLost();
	}

	@Test
	public void testCardWithKeyWhichIsNotAsSpecifiedAndWhichStopsRespondingAtItsSignature() throws Exception {
		// the backend verifies nothing of a card which was not completely read
		EmulatedMts7Card onBackend = EmulatedMts7Card.newBuilder(issuer)
				.withCurve("P-384")
				.withInternalAuthenticate(authenticate -> authenticate.lost())
				.build();
		assertThatRead(() -> EmulatedMts7CardReader.verifyOnBackend(onBackend, keys)).isLost();

		// the device has verified the certificate when the card stops responding, so the card is to blame for it
		EmulatedMts7Card onDevice = EmulatedMts7Card.newBuilder(issuer)
				.withCurve("P-384")
				.withInternalAuthenticate(authenticate -> authenticate.lost())
				.build();
		assertThatRead(() -> EmulatedMts7CardReader.verifyOnDevice(onDevice, keys, executor))
				.blamesTheCardWith(NonCompliantIccKeyInvalidCardMts7Exception.class)
				.hasSuppressedLost();
	}

	@Test
	public void testForgedCardWithoutApplicationIdentifierWhichStopsRespondingIsToBlameForItsCertificate() throws Exception {
		// two things are wrong with what was read of the card: the certificate is checked first
		EmulatedMts7Card onDevice = EmulatedMts7Card.newBuilder(issuer)
				.withSigner(issuer.impostor())
				.withSelectApplication(select -> select.withoutApplicationIdentifier())
				.withInternalAuthenticate(authenticate -> authenticate.lost())
				.build();
		assertThatRead(() -> EmulatedMts7CardReader.verifyOnDevice(onDevice, keys, executor))
				.blamesTheCardWith(TrustChainInvalidCardMts7Exception.class)
				.hasSuppressedLost();
	}

	// a cloned card has the certificate of a valid card, so only its signature shows it

	@Test
	public void testClonedCardWithoutApplicationIdentifierIsToBlameForItsSignature() throws Exception {
		// the signature is checked before the application-related data
		EmulatedMts7Card onBackend = EmulatedMts7Card.newBuilder(issuer)
				.withSelectApplication(select -> select.withoutApplicationIdentifier())
				.withInternalAuthenticate(authenticate -> authenticate.cloned())
				.build();
		assertThatRead(() -> EmulatedMts7CardReader.verifyOnBackend(onBackend, keys))
				.blamesTheCardWith(KeyPairInvalidCardMts7Exception.class);

		EmulatedMts7Card onDevice = EmulatedMts7Card.newBuilder(issuer)
				.withSelectApplication(select -> select.withoutApplicationIdentifier())
				.withInternalAuthenticate(authenticate -> authenticate.cloned())
				.build();
		assertThatRead(() -> EmulatedMts7CardReader.verifyOnDevice(onDevice, keys, executor))
				.blamesTheCardWith(KeyPairInvalidCardMts7Exception.class);
	}

	// a card which changes between reads

	@Test
	public void testCardWithAnotherCertificateTheSecondTimeOnTheBackend() throws Exception {
		// the certificate of a card which an impostor has signed
		byte[] forged = EmulatedMts7Card.newBuilder(issuer)
				.withSigner(issuer.impostor())
				.build()
				.getResources()
				.getMobileTicketBundle();

		// its own certificate the first time it is read, and the forged one after that: each read is judged by what was read then
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withGetMobileTicketBundle(mtb -> mtb.changing(forged))
				.build();

		Mts7Card first = EmulatedMts7CardReader.verifyOnBackend(card, keys);
		assertTrue(first.isVerifiedTrustChain());

		assertThatRead(() -> EmulatedMts7CardReader.verifyOnBackend(card, keys))
				.blamesTheCardWith(TrustChainInvalidCardMts7Exception.class);
	}

	@Test
	public void testCardWithAnotherCertificateTheSecondTimeOnTheDevice() throws Exception {
		byte[] forged = EmulatedMts7Card.newBuilder(issuer)
				.withSigner(issuer.impostor())
				.build()
				.getResources()
				.getMobileTicketBundle();

		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withGetMobileTicketBundle(mtb -> mtb.changing(forged))
				.build();

		Mts7Card first = EmulatedMts7CardReader.verifyOnDevice(card, keys, executor);
		assertTrue(first.isVerifiedTrustChain());

		assertThatRead(() -> EmulatedMts7CardReader.verifyOnDevice(card, keys, executor))
				.blamesTheCardWith(TrustChainInvalidCardMts7Exception.class);
	}

	@Test
	public void testCardWhichRejectsTheFirstLengthDoesNotChangeItsCertificateForThat() throws Exception {
		// the card rejects the length of the first command, and the reader asks again with another length: that is not another read, so the card
		// still returns its own certificate
		byte[] forged = EmulatedMts7Card.newBuilder(issuer)
				.withSigner(issuer.impostor())
				.build()
				.getResources()
				.getMobileTicketBundle();

		EmulatedMts7Card onBackend = EmulatedMts7Card.newBuilder(issuer)
				.withGetMobileTicketBundle(mtb -> mtb.retried().changing(forged))
				.build();
		assertTrue(EmulatedMts7CardReader.verifyOnBackend(onBackend, keys).isVerifiedTrustChain());
		assertThatRead(() -> EmulatedMts7CardReader.verifyOnBackend(onBackend, keys))
				.blamesTheCardWith(TrustChainInvalidCardMts7Exception.class);

		EmulatedMts7Card onDevice = EmulatedMts7Card.newBuilder(issuer)
				.withGetMobileTicketBundle(mtb -> mtb.retried().changing(forged))
				.build();
		assertTrue(EmulatedMts7CardReader.verifyOnDevice(onDevice, keys, executor).isVerifiedTrustChain());
		assertThatRead(() -> EmulatedMts7CardReader.verifyOnDevice(onDevice, keys, executor))
				.blamesTheCardWith(TrustChainInvalidCardMts7Exception.class);
	}
}
