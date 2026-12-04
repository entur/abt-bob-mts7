package no.entur.abt.bob.mts7.emulator;

import no.entur.abt.bob.mts7.api.apdu.ResponseAPDU;

/**
 * The status words which the emulated cards respond with, as responses built with {@linkplain ResponseAPDU#newBuilder()}.
 */

public final class StatusWords {

	public static final byte[] SUCCESS = statusWord(0x9000);
	public static final byte[] WRONG_LENGTH = statusWord(0x6700);
	public static final byte[] INSTRUCTION_NOT_SUPPORTED = statusWord(0x6D00);
	public static final byte[] CLASS_NOT_SUPPORTED = statusWord(0x6E00);
	public static final byte[] FILE_NOT_FOUND = statusWord(0x6A82);
	public static final byte[] REFERENCED_DATA_NOT_FOUND = statusWord(0x6A88);
	public static final byte[] NO_PRECISE_DIAGNOSIS = statusWord(0x6F00);

	/**
	 * @param count the number of bytes which there is more of (61xx), or zero for not saying how many
	 * @return the status word
	 */

	public static byte[] more(int count) {
		return ResponseAPDU.newBuilder()
				.withStatusWord(0x61, Math.min(count, 0xFF))
				.build()
				.getBytes();
	}

	/**
	 * @param le the Le which the card asks for (6Cxx), where 256 is 00
	 * @return the status word
	 */

	public static byte[] wrongLe(int le) {
		return ResponseAPDU.newBuilder()
				.withStatusWord(0x6C, le & 0xFF)
				.build()
				.getBytes();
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
		return ResponseAPDU.newBuilder()
				.withData(data)
				.withStatusWord(0x9000)
				.build()
				.getBytes();
	}

	/**
	 * @param data       response data
	 * @param statusWord the status word, of two bytes
	 * @return the response APDU: the data, and the status word
	 */

	public static byte[] append(byte[] data, byte[] statusWord) {
		if (statusWord.length != 2) {
			throw new IllegalArgumentException("Expected a status word of two bytes, not " + statusWord.length);
		}
		return ResponseAPDU.newBuilder()
				.withData(data)
				.withStatusWord(statusWord[0] & 0xFF, statusWord[1] & 0xFF)
				.build()
				.getBytes();
	}

	private static byte[] statusWord(int statusWord) {
		return ResponseAPDU.newBuilder()
				.withStatusWord(statusWord)
				.build()
				.getBytes();
	}

	private StatusWords() {
	}
}
