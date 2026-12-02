package no.entur.abt.bob.mts7.example;

import static no.entur.abt.bob.mts7.emulator.assertions.EmulatedMts7CardAssertions.assertThat;
import static no.entur.abt.bob.mts7.emulator.assertions.Mts7CardAssertions.assertThat;
import static no.entur.abt.bob.mts7.emulator.assertions.EmulatedMts7CardAssertions.assertThatRead;

import org.junit.jupiter.api.Test;

import no.entur.abt.bob.mts7.api.exception.InvalidCardMts7Exception;
import no.entur.abt.bob.mts7.api.exception.UnexpectedCardResponseException;
import no.entur.abt.bob.mts7.core.exception.TrustChainInvalidCardMts7Exception;
import no.entur.abt.bob.mts7.emulator.EmulatedMts7Card;

/**
 * What a card does when it is asked for its MTB, its certificate (GET DATA of 7F21): each of the known implementations, on a card which is otherwise valid.
 */

public class SabotagedGetMobileTicketBundleTest extends AbstractSabotagedCardTest {

	@Test
	public void testValid() throws Exception {
		// what a valid card does, and the default
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withGetMobileTicketBundle(mtb -> mtb.valid())
				.build();

		assertThat(card).isVerifiedBothWays(verifier);
	}

	@Test
	public void testResponseChaining() throws Exception {
		// a card without extended length, which returns its MTB in parts of 50 bytes
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withExtendedLength(false)
				.withMaximumResponseLength(50)
				.build();

		assertThat(card).isVerifiedBothWays(verifier);
	}

	@Test
	public void testRetried() throws Exception {
		// valid: the card rejects the first length, and returns its MTB when the reader asks again
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withGetMobileTicketBundle(mtb -> mtb.retried())
				.build();

		assertThat(card).isVerifiedBothWays(verifier);
	}

	@Test
	public void testNullBundle() throws Exception {
		// CBOR null as the MTB
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withGetMobileTicketBundle(mtb -> mtb.nullBundle())
				.build();

		assertThat(card).isBlamedBothWaysWith(InvalidCardMts7Exception.class, verifier);
	}

	@Test
	public void testWrongLength() throws Exception {
		// the card rejects every length
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withGetMobileTicketBundle(mtb -> mtb.wrongLength())
				.build();

		assertThat(card).isBlamedBothWaysWith(UnexpectedCardResponseException.class, verifier);
	}

	@Test
	public void testWrongLe() throws Exception {
		// the card asks for another Le, and then rejects that length
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withGetMobileTicketBundle(mtb -> mtb.wrongLe())
				.build();

		assertThat(card).isBlamedBothWaysWith(UnexpectedCardResponseException.class, verifier);
	}

	@Test
	public void testIncomplete() throws Exception {
		// the first 100 bytes, and that there is more, but the rest never comes
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withGetMobileTicketBundle(mtb -> mtb.incomplete(100))
				.build();

		assertThat(card).isBlamedBothWaysWith(UnexpectedCardResponseException.class, verifier);
	}

	@Test
	public void testEndless() throws Exception {
		// nothing but that there is more, for as long as the reader asks
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withGetMobileTicketBundle(mtb -> mtb.endless())
				.build();

		assertThat(card).isBlamedBothWaysWith(UnexpectedCardResponseException.class, verifier);
	}

	@Test
	public void testLost() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withGetMobileTicketBundle(mtb -> mtb.lost())
				.build();

		assertThat(card).isLostBothWays(verifier);
	}

	@Test
	public void testLostInTheMiddle() throws Exception {
		// a card without extended length, which returns its MTB in parts of 50 bytes, and stops responding at the second GET RESPONSE
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withExtendedLength(false)
				.withMaximumResponseLength(50)
				.withGetMobileTicketBundle(mtb -> mtb.lostInTheMiddle(2))
				.build();

		assertThat(card).isLostBothWays(verifier);
	}

	@Test
	public void testChangingOnTheBackend() throws Exception {
		// its own certificate the first time it is read, and a forged one after that: each read is judged by what was read then
		EmulatedMts7Card card = changing();

		assertThat(verifier.verifyOnBackend(card)).isVerified();
		assertThatRead(() -> verifier.verifyOnBackend(card))
				.blamesTheCardWith(TrustChainInvalidCardMts7Exception.class);
	}

	@Test
	public void testChangingOnTheDevice() throws Exception {
		EmulatedMts7Card card = changing();

		assertThat(verifier.verifyOnDevice(card)).isVerified();
		assertThatRead(() -> verifier.verifyOnDevice(card))
				.blamesTheCardWith(TrustChainInvalidCardMts7Exception.class);
	}

	private static EmulatedMts7Card changing() {
		// the certificate of a card which an impostor has signed
		byte[] forged = EmulatedMts7Card.newBuilder(issuer)
				.withSigner(issuer.impostor())
				.build()
				.getResources()
				.getMobileTicketBundle();

		return EmulatedMts7Card.newBuilder(issuer)
				.withGetMobileTicketBundle(mtb -> mtb.changing(forged))
				.build();
	}
}
