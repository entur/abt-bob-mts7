package no.entur.abt.bob.mts7.api.apdu;

/**
 * What the lengths of a command (Lc and Le) say about who is to blame when a card rejects it with wrong length (6700), by what MTS7 requires of a card. The reader which sends the commands
 * and the verifier which later reads the exchanges must agree on this: otherwise the reader gives up where the verifier says that it should have gone on, or
 * the other way around, and the wrong one is blamed. So both use these.
 */

public final class Mts7CommandLengths {

	private Mts7CommandLengths() {
	}

	/**
	 * An extended length has a zero byte where a short length has its Lc or Le (ISO/IEC 7816-4 section 5.1), except for a short Le of 00 at the end of the
	 * command.
	 *
	 * @param command the command
	 * @return true if the command has an extended length
	 */

	public static boolean isExtendedLengthCommand(byte[] command) {
		return command.length > 5 && command[4] == 0x00;
	}

	/**
	 * @param response the response
	 * @return true if the response is wrong length (6700), without data
	 */

	public static boolean isWrongLengthResponse(byte[] response) {
		return response.length == 2 && (response[0] & 0xFF) == 0x67 && response[1] == 0x00;
	}

	/**
	 * @param response the response
	 * @return true if the response is wrong Le, with the exact length in SW2 (6Cxx, ISO/IEC 7816-4 section 5.6), without data
	 */

	public static boolean isWrongLeResponse(byte[] response) {
		return response.length == 2 && (response[0] & 0xFF) == 0x6C;
	}

	/**
	 * Whether a card must accept the lengths of a command, so that the card is to blame if it rejects them with wrong length (6700), and there are no other
	 * lengths for a reader to send the command with:
	 * <ul>
	 * <li>A card MUST support the commands of ISO/IEC 7816-4, and MUST support response chaining with GET RESPONSE (MTS7 section 2.1). Extended length is what
	 * it need not support (section 3.1.4). So every card accepts a command with short lengths which asks for all of the response (a short Le of 00): what
	 * does not fit in one response, the card returns in parts.</li>
	 * <li>Select application need not return anything (File Management Data is a SHOULD, section 3.1.1), so every card accepts it without Le as well.</li>
	 * </ul>
	 * A card may reject anything else: an extended length, a short Le for an exact number of bytes, or a command which leaves out Le where there is a
	 * response. Then the reader is to send the command again with a short Le of 00, and is to blame if it does not.
	 *
	 * @param command the command
	 * @return true if the card must accept the lengths of the command
	 */

	public static boolean commandMustBeAccepted(byte[] command) {
		if (command.length < 4 || isExtendedLengthCommand(command)) {
			return false;
		}
		int ne;
		try {
			ne = new CommandAPDU(command).getNe();
		} catch (RuntimeException e) {
			// a malformed command, which is the fault of the reader anyway
			return false;
		}
		return ne == 256 || (ne == 0 && isSelectApplicationCommand(command));
	}

	// SELECT by name: 00 A4 04 00
	private static boolean isSelectApplicationCommand(byte[] command) {
		return command[0] == 0x00 && (command[1] & 0xFF) == 0xA4 && command[2] == 0x04 && command[3] == 0x00;
	}
}
