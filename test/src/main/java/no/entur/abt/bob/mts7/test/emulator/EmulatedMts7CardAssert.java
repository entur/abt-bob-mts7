package no.entur.abt.bob.mts7.test.emulator;

import java.util.Arrays;

import org.assertj.core.api.AbstractAssert;

import no.entur.abt.bob.mts7.test.SimulatedCard;
import no.entur.abt.bob.mts7.utils.ByteArrayHexStringConverter;

/**
 * Assertions on an {@linkplain EmulatedMts7Card} after it was read: what it got from the reader, and what it returned.
 */

public class EmulatedMts7CardAssert extends AbstractAssert<EmulatedMts7CardAssert, EmulatedMts7Card> {

	/**
	 * The most commands which a reader sends in a read: it gives up after 256 GET RESPONSE commands.
	 */

	public static final int MAXIMUM_COMMANDS = 300;

	public EmulatedMts7CardAssert(EmulatedMts7Card actual) {
		super(actual, EmulatedMts7CardAssert.class);
	}

	/**
	 * Whatever the card answered, the reader stopped asking.
	 *
	 * @return this
	 */

	public EmulatedMts7CardAssert hasStoppedTheReader() {
		return hasStoppedTheReaderIn(1);
	}

	/**
	 * Whatever the card answered, the reader stopped asking, each time the card was read.
	 *
	 * @param reads how many times the card was read
	 * @return this
	 */

	public EmulatedMts7CardAssert hasStoppedTheReaderIn(int reads) {
		isNotNull();
		int commands = actual.getCommands().size();
		if (commands > MAXIMUM_COMMANDS * reads) {
			failWithMessage("Expected the reader to stop asking within %s commands in %s reads, but the card got %s", MAXIMUM_COMMANDS * reads, reads, commands);
		}
		return this;
	}

	/**
	 * @param count the number of commands which the card got
	 * @return this
	 */

	public EmulatedMts7CardAssert hasReceivedCommands(int count) {
		isNotNull();
		if (actual.getCommands().size() != count) {
			failWithMessage("Expected the card to have got %s commands, but it got %s", count, actual.getCommands().size());
		}
		return this;
	}

	/**
	 * @param index   which command, from zero
	 * @param command the command which the card got
	 * @return this
	 */

	public EmulatedMts7CardAssert hasReceivedCommand(int index, byte[] command) {
		isNotNull();
		if (actual.getCommands().size() <= index) {
			failWithMessage("Expected command %s to be %s, but the card got %s commands", index, hex(command), actual.getCommands().size());
		}
		if (!Arrays.equals(command, actual.getCommands().get(index))) {
			failWithMessage("Expected command %s to be %s, but it was %s", index, hex(command), hex(actual.getCommands().get(index)));
		}
		return this;
	}

	/**
	 * @param command a command which the card did not get
	 * @return this
	 */

	public EmulatedMts7CardAssert hasNotReceivedCommand(byte[] command) {
		isNotNull();
		for (int i = 0; i < actual.getCommands().size(); i++) {
			if (Arrays.equals(command, actual.getCommands().get(i))) {
				failWithMessage("Expected the card not to have got %s, but it was command %s", hex(command), i);
			}
		}
		return this;
	}

	/**
	 * No response of the card has more data than its command asked for (Le), or than the card says that a response may have, in its application-related
	 * data.
	 *
	 * @return this
	 */

	public EmulatedMts7CardAssert hasResponsesWithinLengths() {
		isNotNull();
		int maximum = actual.getResources().getMaximumResponseApduLength();

		for (int i = 0; i < actual.getResponses().size(); i++) {
			byte[] command = actual.getCommands().get(i);
			byte[] response = actual.getResponses().get(i);

			// Le is the last byte of a short command, where 0 is 256
			int ne = SimulatedCard.isExtendedLength(command) ? SimulatedCard.getNe(command)
					: (command[command.length - 1] == 0 ? 256 : command[command.length - 1] & 0xFF);
			int data = response.length - StatusWords.SUCCESS.length;

			if (data > ne) {
				failWithMessage("Expected response %s to have at most the %s bytes of data which its command asked for, but it has %s", i, ne, data);
			}
			if (response.length > maximum) {
				failWithMessage("Expected response %s to be at most the %s bytes which the card says, but it is %s", i, maximum, response.length);
			}
		}
		return this;
	}

	/**
	 * @param length the length of the longest response of the card, with its status word
	 * @return this
	 */

	public EmulatedMts7CardAssert hasLongestResponseOf(int length) {
		isNotNull();
		int longest = 0;
		for (byte[] response : actual.getResponses()) {
			longest = Math.max(longest, response.length);
		}
		if (longest != length) {
			failWithMessage("Expected the longest response of the card to be %s bytes, but it was %s", length, longest);
		}
		return this;
	}

	private static String hex(byte[] bytes) {
		return ByteArrayHexStringConverter.toHexString(bytes);
	}
}
