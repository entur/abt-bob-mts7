package no.entur.abt.bob.mts7.api.apdu;

/**
 * What the lengths of a command (Lc and Le) say about who is to blame when a card rejects it with wrong length (6700). The reader which sends the commands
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

	public static boolean isExtendedLength(byte[] command) {
		return command.length > 5 && command[4] == 0x00;
	}

	/**
	 * @param response the response
	 * @return true if the response is wrong length (6700), without data
	 */

	public static boolean isWrongLength(byte[] response) {
		return response.length == 2 && (response[0] & 0xFF) == 0x67 && response[1] == 0x00;
	}

	/**
	 * Whether a command has the lengths of an example in MTS7 which every card must accept, so that the card is to blame for rejecting them with wrong length
	 * (6700): select application with a short Le of 00 (section 4.1.1) or without Le (appendix A), and internal authenticate with a short Le of 00 (section
	 * 4.1.4). The examples of GET (NEXT) DATA and GET RESPONSE have an extended Le, which the card need not support (section 3.1.4), and there is no example of
	 * GET DATA of the application-related data.
	 *
	 * @param command the command
	 * @return true if the card must accept the lengths of the command
	 */

	public static boolean hasExampleLengths(byte[] command) {
		if (command.length < 4 || isExtendedLength(command)) {
			return false;
		}
		CommandAPDU apdu;
		try {
			apdu = new CommandAPDU(command);
		} catch (RuntimeException e) {
			// a malformed command, which is the fault of the reader anyway
			return false;
		}
		if (isSelectApplication(command)) {
			return apdu.getNe() == 256 || apdu.getNe() == 0;
		}
		if (isInternalAuthenticate(command)) {
			return apdu.getNe() == 256;
		}
		return false;
	}

	/**
	 * Whether there are no other lengths to send a command with, if the card rejects it with wrong length (6700): it has a short Le of 00, which asks for all
	 * of the response, and which this library takes every card to accept, as extended length is what a card need not support (MTS7 section 3.1.4). A card which
	 * rejects that too cannot be read, and so is to blame.
	 *
	 * @param command the command
	 * @return true if the command has a short Le of 00
	 */

	public static boolean hasNoOtherLengths(byte[] command) {
		if (isExtendedLength(command)) {
			return false;
		}
		try {
			return new CommandAPDU(command).getNe() == 256;
		} catch (RuntimeException e) {
			// a malformed command, which is the fault of the reader anyway
			return false;
		}
	}

	// SELECT by name: 00 A4 04 00
	private static boolean isSelectApplication(byte[] command) {
		return command[0] == 0x00 && (command[1] & 0xFF) == 0xA4 && command[2] == 0x04 && command[3] == 0x00;
	}

	// INTERNAL AUTHENTICATE: 00 88 00 00
	private static boolean isInternalAuthenticate(byte[] command) {
		return command[0] == 0x00 && (command[1] & 0xFF) == 0x88 && command[2] == 0x00 && command[3] == 0x00;
	}
}
