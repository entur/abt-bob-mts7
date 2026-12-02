package no.entur.abt.bob.mts7.example;

import static no.entur.abt.bob.mts7.test.assertions.EmulatedMts7CardAssertions.assertThat;
import org.junit.jupiter.api.Test;

import no.entur.abt.bob.mts7.api.exception.UnexpectedCardResponseException;
import no.entur.abt.bob.mts7.test.emulator.EmulatedMts7Card;

/**
 * What a card does when it is asked for its application-related data (GET DATA of 6E): each of the known implementations, on a card which is otherwise
 * valid. The reader only asks a card which did not return the application-related data when the application was selected, so these cards do not.
 */

public class SabotagedGetApplicationRelatedDataTest extends AbstractSabotagedCardTest {

	@Test
	public void testValid() throws Exception {
		// what a valid card does, and the default
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withSelectApplication(select -> select.empty())
				.withGetApplicationRelatedData(data -> data.valid())
				.build();

		assertThat(card).isVerifiedBothWays(verifier);
	}

	@Test
	public void testWrongLength() throws Exception {
		// the card rejects every length
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
						.withSelectApplication(select -> select.empty())
						.withGetApplicationRelatedData(data -> data.wrongLength())
						.build();

		assertThat(card).isBlamedBothWaysWith(UnexpectedCardResponseException.class, verifier);
	}

	@Test
	public void testIncomplete() throws Exception {
		// the card says that there is more, but never returns it
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
						.withSelectApplication(select -> select.empty())
						.withGetApplicationRelatedData(data -> data.incomplete())
						.build();

		assertThat(card).isBlamedBothWaysWith(UnexpectedCardResponseException.class, verifier);
	}

	@Test
	public void testEndless() throws Exception {
		// nothing but that there is more, for as long as the reader asks
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
						.withSelectApplication(select -> select.empty())
						.withGetApplicationRelatedData(data -> data.endless())
						.build();

		assertThat(card).isBlamedBothWaysWith(UnexpectedCardResponseException.class, verifier);
	}

	@Test
	public void testLost() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withSelectApplication(select -> select.empty())
				.withGetApplicationRelatedData(data -> data.lost())
				.build();

		assertThat(card).isLostBothWays(verifier);
	}
}
