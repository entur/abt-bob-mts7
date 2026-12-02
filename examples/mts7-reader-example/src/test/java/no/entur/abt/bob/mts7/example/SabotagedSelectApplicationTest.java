package no.entur.abt.bob.mts7.example;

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
		verifier.assertThatCard(() -> EmulatedMts7Card.newBuilder(issuer)
				.withSelectApplication(select -> select.fileManagementData())
				.build()).isVerified();
	}

	@Test
	public void testEmpty() throws Exception {
		// valid: nothing but that the application was selected, so the reader asks for the application-related data
		verifier.assertThatCard(() -> EmulatedMts7Card.newBuilder(issuer)
				.withSelectApplication(select -> select.empty())
				.build()).isVerified();
	}

	@Test
	public void testMalformed() throws Exception {
		// a response which is not well-formed is made up for by the application-related data, which the reader then asks for
		verifier.assertThatCard(() -> EmulatedMts7Card.newBuilder(issuer)
				.withSelectApplication(select -> select.malformed())
				.build()).isVerified();
	}

	@Test
	public void testIncomplete() throws Exception {
		// the rest of the response never comes, which is made up for by the application-related data, which the reader then asks for
		verifier.assertThatCard(() -> EmulatedMts7Card.newBuilder(issuer)
				.withSelectApplication(select -> select.incomplete())
				.build()).isVerified();
	}

	@Test
	public void testWithoutApplicationIdentifier() throws Exception {
		// application-related data without an application identifier, which nothing makes up for
		verifier.assertThatCard(() -> EmulatedMts7Card.newBuilder(issuer)
				.withSelectApplication(select -> select.withoutApplicationIdentifier())
				.build())
				.blamesTheCardWith(InvalidCardMts7Exception.class);
	}

	@Test
	public void testWrongLe() throws Exception {
		// the card asks for another Le, and then rejects that length
		verifier.assertThatCard(() -> EmulatedMts7Card.newBuilder(issuer)
				.withSelectApplication(select -> select.wrongLe())
				.build())
				.blamesTheCardWith(UnableToSelectApplicationException.class);
	}

	@Test
	public void testEndless() throws Exception {
		// nothing but that there is more, for as long as the reader asks
		verifier.assertThatCard(() -> EmulatedMts7Card.newBuilder(issuer)
				.withSelectApplication(select -> select.endless())
				.build())
				.blamesTheCardWith(UnableToSelectApplicationException.class);
	}

	@Test
	public void testLost() throws Exception {
		verifier.assertThatCard(() -> EmulatedMts7Card.newBuilder(issuer)
				.withSelectApplication(select -> select.lost())
				.build()).isLost();
	}
}
