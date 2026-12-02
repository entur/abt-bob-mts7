package no.entur.abt.bob.mts7.test.emulator;

/**
 * The status words which the emulated cards respond with.
 */

public final class StatusWords {

	public static final byte[] SUCCESS = { (byte) 0x90, 0x00 };
	public static final byte[] WRONG_LENGTH = { 0x67, 0x00 };
	public static final byte[] INSTRUCTION_NOT_SUPPORTED = { 0x6D, 0x00 };

	/**
	 * @param count the number of bytes which there is more of (61xx), or zero for not saying how many
	 * @return the status word
	 */

	public static byte[] more(int count) {
		return new byte[] { 0x61, (byte) Math.min(count, 0xFF) };
	}

	/**
	 * @param le the Le which the card asks for (6Cxx)
	 * @return the status word
	 */

	public static byte[] wrongLe(int le) {
		return new byte[] { 0x6C, (byte) le };
	}

	/**
	 * @param response a response APDU
	 * @return whether the command was successful (9000)
	 */

	public static boolean isSuccess(byte[] response) {
		return response.length >= 2 && response[response.length - 2] == (byte) 0x90 && response[response.length - 1] == 0x00;
	}

	/**
	 * @param response a response APDU
	 * @return whether there is more of the response (61xx)
	 */

	public static boolean isMore(byte[] response) {
		return response.length >= 2 && response[response.length - 2] == 0x61;
	}

	/**
	 * @param response a response APDU
	 * @return whether the card rejected the length of the command (6700), without executing it
	 */

	public static boolean isWrongLength(byte[] response) {
		return response.length == 2 && response[0] == 0x67 && response[1] == 0x00;
	}

	/**
	 * @param response a response APDU
	 * @return whether the card asked for another Le (6Cxx), without executing the command
	 */

	public static boolean isWrongLe(byte[] response) {
		return response.length == 2 && response[0] == 0x6C;
	}

	/**
	 * @param data response data
	 * @return the response APDU: the data, and that the command was successful
	 */

	public static byte[] success(byte[] data) {
		return append(data, SUCCESS);
	}

	public static byte[] append(byte[] data, byte[] statusWord) {
		byte[] result = new byte[data.length + statusWord.length];
		System.arraycopy(data, 0, result, 0, data.length);
		System.arraycopy(statusWord, 0, result, data.length, statusWord.length);
		return result;
	}

	private StatusWords() {
	}
}
