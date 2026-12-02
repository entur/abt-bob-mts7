package no.entur.abt.bob.mts7.example;

import org.junit.jupiter.api.Test;

import no.entur.abt.bob.mts7.api.InvalidCardMts7Exception;
import no.entur.abt.bob.mts7.api.UnexpectedCardResponseException;
import no.entur.abt.bob.mts7.core.exception.TrustChainInvalidCardMts7Exception;
import no.entur.abt.bob.mts7.test.emulator.EmulatedMts7Card;
import no.entur.abt.bob.mts7.test.emulator.EmulatedMts7CardAssertions;

/**
 * What a card does when it is asked for its MTB, its certificate (GET DATA of 7F21): each of the known implementations, on a card which is otherwise valid.
 */

public class SabotagedGetMobileTicketBundleTest extends AbstractSabotagedCardTest {

	@Test
	public void testValid() throws Exception {
		// what a valid card does, and the default
		assertVerified(() -> EmulatedMts7Card.newBuilder(issuer)
				.withGetMobileTicketBundle(mtb -> mtb.valid())
				.build());
	}

	@Test
	public void testResponseChaining() throws Exception {
		// a card without extended length, which returns its MTB in parts of 50 bytes
		assertVerified(() -> EmulatedMts7Card.newBuilder(issuer)
				.withExtendedLength(false)
				.withMaximumResponseLength(50)
				.build());
	}

	@Test
	public void testRetried() throws Exception {
		// valid: the card rejects the first length, and returns its MTB when the reader asks again
		assertVerified(() -> EmulatedMts7Card.newBuilder(issuer)
				.withGetMobileTicketBundle(mtb -> mtb.retried())
				.build());
	}

	@Test
	public void testNullBundle() throws Exception {
		// CBOR null as the MTB
		assertInvalidCard(InvalidCardMts7Exception.class, () -> EmulatedMts7Card.newBuilder(issuer)
				.withGetMobileTicketBundle(mtb -> mtb.nullBundle())
				.build());
	}

	@Test
	public void testWrongLength() throws Exception {
		// the card rejects every length
		assertInvalidCard(UnexpectedCardResponseException.class, () -> EmulatedMts7Card.newBuilder(issuer)
				.withGetMobileTicketBundle(mtb -> mtb.wrongLength())
				.build());
	}

	@Test
	public void testWrongLe() throws Exception {
		// the card asks for another Le, and then rejects that length
		assertInvalidCard(UnexpectedCardResponseException.class, () -> EmulatedMts7Card.newBuilder(issuer)
				.withGetMobileTicketBundle(mtb -> mtb.wrongLe())
				.build());
	}

	@Test
	public void testIncomplete() throws Exception {
		// the first 100 bytes, and that there is more, but the rest never comes
		assertInvalidCard(UnexpectedCardResponseException.class, () -> EmulatedMts7Card.newBuilder(issuer)
				.withGetMobileTicketBundle(mtb -> mtb.incomplete(100))
				.build());
	}

	@Test
	public void testEndless() throws Exception {
		// nothing but that there is more, for as long as the reader asks
		assertInvalidCard(UnexpectedCardResponseException.class, () -> EmulatedMts7Card.newBuilder(issuer)
				.withGetMobileTicketBundle(mtb -> mtb.endless())
				.build());
	}

	@Test
	public void testLost() throws Exception {
		assertLost(() -> EmulatedMts7Card.newBuilder(issuer)
				.withGetMobileTicketBundle(mtb -> mtb.lost())
				.build());
	}

	@Test
	public void testLostInTheMiddle() throws Exception {
		// a card without extended length, which returns its MTB in parts of 50 bytes, and stops responding at the second GET RESPONSE
		assertLost(() -> EmulatedMts7Card.newBuilder(issuer)
				.withExtendedLength(false)
				.withMaximumResponseLength(50)
				.withGetMobileTicketBundle(mtb -> mtb.lostInTheMiddle(2))
				.build());
	}

	@Test
	public void testChangingOnTheBackend() throws Exception {
		// its own certificate the first time it is read, and a forged one after that: each read is judged by what was read then
		EmulatedMts7Card card = changing();

		assertVerified(readOnBackend(card));
		EmulatedMts7CardAssertions.assertThatRead(() -> readOnBackend(card))
				.blamesTheCardWith(TrustChainInvalidCardMts7Exception.class);
	}

	@Test
	public void testChangingOnTheDevice() throws Exception {
		EmulatedMts7Card card = changing();

		assertVerified(readOnDevice(card));
		EmulatedMts7CardAssertions.assertThatRead(() -> readOnDevice(card))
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
