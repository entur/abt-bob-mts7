package no.entur.abt.bob.mts7.emulator.assertions;

import java.util.Arrays;

import org.assertj.core.api.AbstractAssert;

import no.entur.abt.bob.mts7.api.Mts7Card;
import no.entur.abt.bob.mts7.api.apdu.CommandAPDU;
import no.entur.abt.bob.mts7.api.exception.InvalidCardMts7Exception;
import no.entur.abt.bob.mts7.api.util.ByteArrayHexStringConverter;
import no.entur.abt.bob.mts7.emulator.EmulatedMts7Card;
import no.entur.abt.bob.mts7.emulator.StatusWords;

/**
 * Assertions on an {@linkplain EmulatedMts7Card}: what it got from the reader and what it returned, after it was read, and how it is judged by all the verifiers of
 * the library.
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
	 * Whatever the card answered, the reader stopped asking. A card which was not read at all fails.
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
		if (commands < reads) {
			// each read sends at least one command
			failWithMessage("Expected the card to have been read %s times, but it got %s commands", reads, commands);
		}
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
	 * data. For a card which ignores Le, or assumes one for a command which has none, what a command asked for is what the form of the command has room for:
	 * 256 bytes in short length.
	 *
	 * @return this
	 */

	public EmulatedMts7CardAssert hasResponsesWithinLengths() {
		isNotNull();
		int maximum = actual.getResources().getMaximumResponseApduLength();

		for (int i = 0; i < actual.getResponses().size(); i++) {
			byte[] command = actual.getCommands().get(i);
			byte[] response = actual.getResponses().get(i);

			int ne;
			try {
				CommandAPDU apdu = new CommandAPDU(command);
				ne = apdu.getNe();
				if (actual.getResources().isLeIgnored() || (actual.getResources().isLeAssumed() && ne == 0)) {
					// the card answers as to an Le of 00
					ne = apdu.isExtendedLength() ? 65536 : 256;
				}
			} catch (IllegalArgumentException e) {
				// a malformed command, which the card rejected without data
				ne = 0;
			}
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

	/**
	 * The card is verified, with its trust chain, on the backend and on the device. The card is read on the backend, and a {@linkplain EmulatedMts7Card#copy()
	 * copy} of it on the device, so that both reads find the card as it was built. Each time, the reader must stop asking, whatever the card answers.
	 *
	 * @param verifiers the verifiers on the backend and on the device
	 * @return this
	 */

	public EmulatedMts7CardAssert isVerifiedByAll(Mts7CardVerifiers verifiers) {
		isNotNull();
		EmulatedMts7Card onDevice = actual.copy();

		int commands = actual.getCommands().size();
		Mts7Card backend = verify("backend", () -> verifiers.verifyOnBackend(actual));
		hasStoppedTheReader("backend", actual, commands);
		Mts7CardAssertions.assertThat(backend)
				.as("on the backend")
				.isVerified();

		Mts7Card device = verify("device", () -> verifiers.verifyOnDevice(onDevice));
		hasStoppedTheReader("device", onDevice, 0);
		Mts7CardAssertions.assertThat(device)
				.as("on the device")
				.isVerified();
		return this;
	}

	/**
	 * The card is to blame, on the backend and on the device, with exactly this exception. The card is read on the backend, and a
	 * {@linkplain EmulatedMts7Card#copy() copy} of it on the device. Each time, the reader must stop asking, whatever the card answers.
	 *
	 * @param expected the problem on the card side
	 * @param verifiers the verifiers on the backend and on the device
	 * @return this
	 */

	public EmulatedMts7CardAssert isBlamedByAllWith(Class<? extends InvalidCardMts7Exception> expected, Mts7CardVerifiers verifiers) {
		isNotNull();
		EmulatedMts7Card onDevice = actual.copy();

		int commands = actual.getCommands().size();
		EmulatedMts7CardAssertions.assertThatRead(() -> verifiers.verifyOnBackend(actual))
				.as("on the backend")
				.blamesTheCardWith(expected);
		hasStoppedTheReader("backend", actual, commands);

		EmulatedMts7CardAssertions.assertThatRead(() -> verifiers.verifyOnDevice(onDevice))
				.as("on the device")
				.blamesTheCardWith(expected);
		hasStoppedTheReader("device", onDevice, 0);
		return this;
	}

	/**
	 * The card stops responding, on the backend and on the device: the reader cannot tell it from a card which was taken away, so nobody is to blame. The card
	 * is read on the backend, and a {@linkplain EmulatedMts7Card#copy() copy} of it on the device.
	 *
	 * @param verifiers the verifiers on the backend and on the device
	 * @return this
	 */

	public EmulatedMts7CardAssert isLostToAll(Mts7CardVerifiers verifiers) {
		isNotNull();
		EmulatedMts7Card onDevice = actual.copy();

		EmulatedMts7CardAssertions.assertThatRead(() -> verifiers.verifyOnBackend(actual))
				.as("on the backend")
				.isLost();

		EmulatedMts7CardAssertions.assertThatRead(() -> verifiers.verifyOnDevice(onDevice))
				.as("on the device")
				.isLost();
		return this;
	}

	private interface Verification {

		Mts7Card verify() throws Exception;
	}

	private static Mts7Card verify(String way, Verification verification) {
		try {
			return verification.verify();
		} catch (Exception e) {
			throw new AssertionError("Expected the card to be verified on the " + way + ", but got " + e, e);
		}
	}

	private void hasStoppedTheReader(String way, EmulatedMts7Card card, int commandsBefore) {
		int commands = card.getCommands().size() - commandsBefore;
		if (commands <= 0) {
			failWithMessage("Expected the card to have been read on the %s, but it got no commands", way);
		}
		if (commands > MAXIMUM_COMMANDS) {
			failWithMessage("Expected the reader to stop asking within %s commands on the %s, but the card got %s", MAXIMUM_COMMANDS, way, commands);
		}
	}

	private static String hex(byte[] bytes) {
		return ByteArrayHexStringConverter.toHexString(bytes);
	}
}
