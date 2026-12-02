package no.entur.abt.bob.mts7.test.emulator;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

import java.util.Random;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

/**
 * A copy of a card is read as the card was the first time, although a handler keeps track of what it has been asked, also from one read to the next. The
 * challenge of each read is from a random of the same seed, so that the commands can be compared.
 */

public class EmulatedMts7CardCopyTest {

	private static EmulatedMts7CardIssuer issuer;

	@BeforeAll
	public static void createIssuer() throws Exception {
		issuer = EmulatedMts7CardIssuer.ec(10, "10:1");
	}

	@Test
	public void testCopyOfCardWhichAsksForAnotherLengthOfItsSignature() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withInternalAuthenticate(authenticate -> authenticate.retried())
				.build();
		card.read(new Random(1));

		EmulatedMts7Card copy = card.copy();
		copy.read(new Random(1));

		assertThat(copy.getCommands()).containsExactlyElementsOf(card.getCommands());
	}

	@Test
	public void testCardWhichAsksForAnotherLengthOfItsSignatureIsReadOtherwiseTheSecondTime() throws Exception {
		// why a card is copied: the second time, it signs at once
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withInternalAuthenticate(authenticate -> authenticate.retried())
				.build();
		card.read(new Random(1));
		int firstRead = card.getCommands().size();

		card.read(new Random(1));
		int secondRead = card.getCommands().size() - firstRead;

		assertThat(secondRead).isLessThan(firstRead);
	}

	@Test
	public void testCopyOfCardWhichAsksForAnotherLengthOfTheApplicationResponse() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withSelectApplication(select -> select.wrongLe())
				.build();
		// the reader gives up on the card
		catchThrowable(() -> card.read(new Random(1)));

		EmulatedMts7Card copy = card.copy();
		catchThrowable(() -> copy.read(new Random(1)));

		assertThat(copy.getCommands()).containsExactlyElementsOf(card.getCommands());
	}

	@Test
	public void testCopyOfCardWhichReturnsItsMobileTicketBundleInParts() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withGetMobileTicketBundle(mtb -> mtb.inParts(10))
				.build();
		card.read(new Random(1));

		EmulatedMts7Card copy = card.copy();
		copy.read(new Random(1));

		assertThat(copy.getCommands()).containsExactlyElementsOf(card.getCommands());
	}

	@Test
	public void testCopyHasTheResourcesOfTheCard() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withSerial(0x175F96B61DL)
				.withInternalAuthenticate(authenticate -> authenticate.retried())
				.build();

		EmulatedMts7Card copy = card.copy();

		assertThat(copy.getResources()).isSameAs(card.getResources());
	}

	@Test
	public void testCopyHasNotBeenAskedAnything() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer).build();
		card.read();

		EmulatedMts7Card copy = card.copy();

		assertThat(copy.getCommands()).isEmpty();
	}
}
