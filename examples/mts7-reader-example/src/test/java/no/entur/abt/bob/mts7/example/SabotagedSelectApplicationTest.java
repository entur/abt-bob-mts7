package no.entur.abt.bob.mts7.example;

import static no.entur.abt.bob.mts7.test.assertions.EmulatedMts7CardAssertions.assertThat;
import org.junit.jupiter.api.Test;

import no.entur.abt.bob.mts7.api.exception.InvalidCardMts7Exception;
import no.entur.abt.bob.mts7.api.exception.UnableToSelectApplicationException;
import no.entur.abt.bob.mts7.test.emulator.EmulatedMts7Card;

/**
 * What a card does when the application is selected (SELECT): each of the known implementations, on a card which is otherwise valid.
 */

public class SabotagedSelectApplicationTest extends AbstractSabotagedCardTest {

	@Test
	public void testFileManagementData() throws Exception {
		// what a valid card does, and the default: the File Management Data, with the application-related data
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withSelectApplication(select -> select.fileManagementData())
				.build();

		assertThat(card).isVerifiedBothWays(verifier);
	}

	@Test
	public void testEmpty() throws Exception {
		// valid: nothing but that the application was selected, so the reader asks for the application-related data
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withSelectApplication(select -> select.empty())
				.build();

		assertThat(card).isVerifiedBothWays(verifier);
	}

	@Test
	public void testMalformed() throws Exception {
		// a response which is not well-formed is made up for by the application-related data, which the reader then asks for
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withSelectApplication(select -> select.malformed())
				.build();

		assertThat(card).isVerifiedBothWays(verifier);
	}

	@Test
	public void testIncomplete() throws Exception {
		// the rest of the response never comes, which is made up for by the application-related data, which the reader then asks for
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withSelectApplication(select -> select.incomplete())
				.build();

		assertThat(card).isVerifiedBothWays(verifier);
	}

	@Test
	public void testWithoutApplicationIdentifier() throws Exception {
		// application-related data without an application identifier, which nothing makes up for
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withSelectApplication(select -> select.withoutApplicationIdentifier())
				.build();

		assertThat(card).isBlamedBothWaysWith(InvalidCardMts7Exception.class, verifier);
	}

	@Test
	public void testWrongLe() throws Exception {
		// the card asks for another Le, and then rejects that length
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withSelectApplication(select -> select.wrongLe())
				.build();

		assertThat(card).isBlamedBothWaysWith(UnableToSelectApplicationException.class, verifier);
	}

	@Test
	public void testEndless() throws Exception {
		// nothing but that there is more, for as long as the reader asks
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withSelectApplication(select -> select.endless())
				.build();

		assertThat(card).isBlamedBothWaysWith(UnableToSelectApplicationException.class, verifier);
	}

	@Test
	public void testLost() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withSelectApplication(select -> select.lost())
				.build();

		assertThat(card).isLostBothWays(verifier);
	}
}
