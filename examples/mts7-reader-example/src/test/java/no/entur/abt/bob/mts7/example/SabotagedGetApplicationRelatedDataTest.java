package no.entur.abt.bob.mts7.example;

import org.junit.jupiter.api.Test;

import no.entur.abt.bob.mts7.api.UnexpectedCardResponseException;
import no.entur.abt.bob.mts7.test.emulator.EmulatedMts7Card;

/**
 * What a card does when it is asked for its application-related data (GET DATA of 6E): each of the known implementations, on a card which is otherwise
 * valid. The reader only asks a card which did not return the application-related data when the application was selected, so these cards do not.
 */

public class SabotagedGetApplicationRelatedDataTest extends AbstractSabotagedCardTest {

	@Test
	public void testValid() throws Exception {
		// what a valid card does, and the default
		assertVerified(() -> EmulatedMts7Card.newBuilder(issuer)
				.withSelectApplication(select -> select.empty())
				.withGetApplicationRelatedData(data -> data.valid())
				.build());
	}

	@Test
	public void testWrongLength() throws Exception {
		// the card rejects every length
		assertInvalidCard(UnexpectedCardResponseException.class,
				() -> EmulatedMts7Card.newBuilder(issuer)
						.withSelectApplication(select -> select.empty())
						.withGetApplicationRelatedData(data -> data.wrongLength())
						.build());
	}

	@Test
	public void testIncomplete() throws Exception {
		// the card says that there is more, but never returns it
		assertInvalidCard(UnexpectedCardResponseException.class,
				() -> EmulatedMts7Card.newBuilder(issuer)
						.withSelectApplication(select -> select.empty())
						.withGetApplicationRelatedData(data -> data.incomplete())
						.build());
	}

	@Test
	public void testEndless() throws Exception {
		// nothing but that there is more, for as long as the reader asks
		assertInvalidCard(UnexpectedCardResponseException.class,
				() -> EmulatedMts7Card.newBuilder(issuer)
						.withSelectApplication(select -> select.empty())
						.withGetApplicationRelatedData(data -> data.endless())
						.build());
	}

	@Test
	public void testLost() throws Exception {
		assertLost(() -> EmulatedMts7Card.newBuilder(issuer)
				.withSelectApplication(select -> select.empty())
				.withGetApplicationRelatedData(data -> data.lost())
				.build());
	}
}
