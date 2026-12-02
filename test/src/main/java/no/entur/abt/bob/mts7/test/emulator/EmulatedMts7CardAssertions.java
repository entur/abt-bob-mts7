package no.entur.abt.bob.mts7.test.emulator;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;

import org.junit.jupiter.api.function.Executable;

import no.entur.abt.bob.mts7.api.InvalidCardMts7Exception;
import no.entur.abt.bob.mts7.test.SimulatedCard;

/**
 * Assertions for tests which read an {@linkplain EmulatedMts7Card}: who is to blame when the card is not verified, and that the reader stopped asking.
 * <p>
 * That a card is verified is not among them: what a verifier returns is not known here.
 */

public final class EmulatedMts7CardAssertions {

	/**
	 * The most commands which a reader sends in a read: it gives up after 256 GET RESPONSE commands.
	 */

	public static final int MAXIMUM_COMMANDS = 300;

	/**
	 * The card is to blame, with exactly this exception, and not a subclass of it.
	 *
	 * @param <T>      the exception
	 * @param expected the problem on the card side
	 * @param read     reads and verifies the card
	 * @return the exception which was thrown
	 */

	public static <T extends InvalidCardMts7Exception> T assertInvalidCard(Class<T> expected, Executable read) {
		Throwable e = assertThrows(Throwable.class, read);

		assertEquals(expected, e.getClass(), e.toString());
		return expected.cast(e);
	}

	/**
	 * The card stopped responding: the reader cannot tell it from a card which was taken away, so nobody is to blame.
	 *
	 * @param read reads and verifies the card
	 */

	public static void assertLost(Executable read) {
		assertLost(assertThrows(Throwable.class, read));
	}

	/**
	 * @param e what a reader gets from a card which stopped responding
	 */

	public static void assertLost(Throwable e) {
		assertEquals(IOException.class, e.getClass(), e.toString());
		assertEquals(EmulatedMts7Card.LOST_MESSAGE, e.getMessage());
	}

	/**
	 * The card is to blame for what was read of it, although it then stopped responding: what the reader got from that is suppressed.
	 *
	 * @param e the problem on the card side
	 */

	public static void assertSuppressedLost(InvalidCardMts7Exception e) {
		assertEquals(1, e.getSuppressed().length, e.toString());
		assertLost(e.getSuppressed()[0]);
	}

	/**
	 * Whatever the card answers, the reader stops asking.
	 *
	 * @param card  the card, after it was read
	 * @param reads how many times it was read
	 */

	public static void assertReaderStopped(EmulatedMts7Card card, int reads) {
		assertTrue(card.getCommands().size() <= MAXIMUM_COMMANDS * reads, card.getCommands().size() + " commands in " + reads + " reads");
	}

	/**
	 * No response of the card has more data than its command asked for (Le), or than the card says that a response may have, in its application-related
	 * data.
	 *
	 * @param card the card, after it was read
	 */

	public static void assertResponsesWithinLengths(EmulatedMts7Card card) {
		int maximum = card.getResources().getMaximumResponseApduLength();

		for (int i = 0; i < card.getResponses().size(); i++) {
			byte[] command = card.getCommands().get(i);
			byte[] response = card.getResponses().get(i);

			// Le is the last byte of a short command, where 0 is 256
			int ne = SimulatedCard.isExtendedLength(command) ? SimulatedCard.getNe(command)
					: (command[command.length - 1] == 0 ? 256 : command[command.length - 1] & 0xFF);
			int data = response.length - StatusWords.SUCCESS.length;

			assertTrue(data <= ne, "Response " + (i + 1) + " has " + data + " bytes of data, to a command which asked for " + ne);
			assertTrue(response.length <= maximum, "Response " + (i + 1) + " is " + response.length + " bytes, and the card says at most " + maximum);
		}
	}

	private EmulatedMts7CardAssertions() {
	}
}
