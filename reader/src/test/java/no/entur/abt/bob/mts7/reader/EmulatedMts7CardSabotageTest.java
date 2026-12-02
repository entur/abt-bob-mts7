package no.entur.abt.bob.mts7.reader;

import static no.entur.abt.bob.mts7.emulator.assertions.EmulatedMts7CardAssertions.assertThat;
import static no.entur.abt.bob.mts7.emulator.assertions.Mts7CardAssertions.assertThat;
import static no.entur.abt.bob.mts7.emulator.assertions.EmulatedMts7CardAssertions.assertThatRead;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import no.entur.abt.bob.mts7.api.exception.UnexpectedCardResponseException;
import no.entur.abt.bob.mts7.api.Mts7Card;
import no.entur.abt.bob.mts7.core.exception.KeyPairInvalidCardMts7Exception;
import no.entur.abt.bob.mts7.core.exception.NonCompliantIccKeyInvalidCardMts7Exception;
import no.entur.abt.bob.mts7.core.exception.TrustChainInvalidCardMts7Exception;
import no.entur.abt.bob.mts7.core.pki.ParticipantPublicKeys;
import no.entur.abt.bob.mts7.emulator.EmulatedMts7Card;
import no.entur.abt.bob.mts7.emulator.EmulatedMts7CardIssuer;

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

public class EmulatedMts7CardSabotageTest {

	private static EmulatedMts7CardIssuer issuer;
	private static ParticipantPublicKeys keys;

	// reads each card on the backend and on the device
	private static EmulatedMts7CardVerifier verifier;

	@BeforeAll
	public static void createIssuer() throws Exception {
		issuer = EmulatedMts7CardIssuer.ec(10, "10:1");
		keys = ParticipantPublicKeys.newBuilder()
				.withParticipant(issuer.toParticipantMetadata())
				.build();

		verifier = new EmulatedMts7CardVerifier(keys);
	}

	@AfterAll
	public static void closeVerifier() {
		verifier.close();
	}

	// the certificate is checked before the signature

	@Test
	public void testForgedCardWhichReturnsNoSignatureIsToBlameForItsCertificate() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withSigner(issuer.impostor())
				.withInternalAuthenticate(authenticate -> authenticate.empty())
				.build();

		assertThat(card).isBlamedBothWaysWith(TrustChainInvalidCardMts7Exception.class, verifier);
	}

	@Test
	public void testCardWithKeyWhichIsNotAsSpecifiedAndNoSignatureIsToBlameForItsCertificate() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withCurve("P-384")
				.withInternalAuthenticate(authenticate -> authenticate.empty())
				.build();

		assertThat(card).isBlamedBothWaysWith(NonCompliantIccKeyInvalidCardMts7Exception.class, verifier);
	}

	// a card which answers the reader with something else than its signature is to blame for that answer

	@Test
	public void testForgedCardWhichRejectsEveryLengthOfItsSignatureIsToBlameForThat() throws Exception {
		// the reader does not get as far as the verifier: the card is to blame, but not as forged
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withSigner(issuer.impostor())
				.withInternalAuthenticate(authenticate -> authenticate.wrongLength())
				.build();

		assertThat(card).isBlamedBothWaysWith(UnexpectedCardResponseException.class, verifier);
	}

	@Test
	public void testForgedCardWhoseSignatureNeverComesIsToBlameForThat() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withSigner(issuer.impostor())
				.withInternalAuthenticate(authenticate -> authenticate.incomplete())
				.build();

		assertThat(card).isBlamedBothWaysWith(UnexpectedCardResponseException.class, verifier);
	}

	// a card which stops responding

	@Test
	public void testForgedCardWhichStopsRespondingBeforeItsCertificateIsReadIsNotToBlame() throws Exception {
		// a card without extended length, which returns its MTB in parts of 50 bytes, and stops responding at the second GET RESPONSE: nothing
		// which was read shows that it is forged
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withSigner(issuer.impostor())
				.withExtendedLength(false)
				.withMaximumResponseLength(50)
				.withGetMobileTicketBundle(mtb -> mtb.lostInTheMiddle(2))
				.build();

		assertThat(card).isLostBothWays(verifier);
	}

	@Test
	public void testCardWithKeyWhichIsNotAsSpecifiedAndWhichStopsRespondingAtItsSignature() throws Exception {
		// the backend verifies nothing of a card which was not completely read
		EmulatedMts7Card onBackend = EmulatedMts7Card.newBuilder(issuer)
				.withCurve("P-384")
				.withInternalAuthenticate(authenticate -> authenticate.lost())
				.build();
		assertThatRead(() -> verifier.verifyOnBackend(onBackend)).isLost();

		// the device has verified the certificate when the card stops responding, so the card is to blame for it
		EmulatedMts7Card onDevice = EmulatedMts7Card.newBuilder(issuer)
				.withCurve("P-384")
				.withInternalAuthenticate(authenticate -> authenticate.lost())
				.build();
		assertThatRead(() -> verifier.verifyOnDevice(onDevice))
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
		assertThatRead(() -> verifier.verifyOnDevice(onDevice))
				.blamesTheCardWith(TrustChainInvalidCardMts7Exception.class)
				.hasSuppressedLost();
	}

	// a cloned card has the certificate of a valid card, so only its signature shows it

	@Test
	public void testClonedCardWithoutApplicationIdentifierIsToBlameForItsSignature() throws Exception {
		// the signature is checked before the application-related data
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withSelectApplication(select -> select.withoutApplicationIdentifier())
				.withInternalAuthenticate(authenticate -> authenticate.cloned())
				.build();

		assertThat(card).isBlamedBothWaysWith(KeyPairInvalidCardMts7Exception.class, verifier);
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

		Mts7Card first = verifier.verifyOnBackend(card);
		assertThat(first).isVerified();

		assertThatRead(() -> verifier.verifyOnBackend(card))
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

		Mts7Card first = verifier.verifyOnDevice(card);
		assertThat(first).isVerified();

		assertThatRead(() -> verifier.verifyOnDevice(card))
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
		assertThat(verifier.verifyOnBackend(onBackend)).isVerified();
		assertThatRead(() -> verifier.verifyOnBackend(onBackend))
				.blamesTheCardWith(TrustChainInvalidCardMts7Exception.class);

		EmulatedMts7Card onDevice = EmulatedMts7Card.newBuilder(issuer)
				.withGetMobileTicketBundle(mtb -> mtb.retried().changing(forged))
				.build();
		assertThat(verifier.verifyOnDevice(onDevice)).isVerified();
		assertThatRead(() -> verifier.verifyOnDevice(onDevice))
				.blamesTheCardWith(TrustChainInvalidCardMts7Exception.class);
	}
}
