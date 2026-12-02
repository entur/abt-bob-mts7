package no.entur.abt.bob.mts7.emulator;

/**
 * What the emulated card reads from a command APDU.
 */

public final class CommandApdus {

	/**
	 * @param command a command APDU
	 * @return whether its Le is of extended length: three bytes, the first of them 00
	 */

	public static boolean isExtendedLength(byte[] command) {
		return command.length > 5 && command[4] == 0x00;
	}

	/**
	 * @param command a command APDU without data
	 * @return the maximum number of bytes of data which the command asks for (Ne), where an Le of 0 is the most there can be
	 */

	public static int getNe(byte[] command) {
		if (isExtendedLength(command)) {
			int le = ((command[5] & 0xFF) << 8) | (command[6] & 0xFF);
			return le == 0 ? 65536 : le;
		}
		int le = command[4] & 0xFF;
		return le == 0 ? 256 : le;
	}

	private CommandApdus() {
	}
}
