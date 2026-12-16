package no.entur.abt.bob.mts7.test.record;

import java.io.ByteArrayOutputStream;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * The responses of a recording as the card gave them in all, with the parts of a response put together.
 * <p>
 * A recording made as the card sent its responses (see {@linkplain no.entur.abt.bob.mts7.test.ExternalReaderCardFactory#createRecordingCard(long)}) has a
 * response which does not fit in one as 61xx, and the rest of it as the responses to the GET RESPONSE commands which the reader sent, any of which the card
 * may have rejected with another Le to be tried (6700 or 6Cxx, which leave what is left of the response where it is). A recording made with
 * javax.smartcardio as it is has the whole response, as it sends GET RESPONSE itself.
 */

public final class RecordedResponses {

	private static final int GET_DATA = 0xCA;
	private static final int GET_NEXT_DATA = 0xCC;
	private static final int GET_RESPONSE = 0xC0;

	private RecordedResponses() {
		// utility class
	}

	/**
	 * The commands of a recording, each with the complete response to it: a response which came in parts has all of them, and the status word of the last. The
	 * GET RESPONSE commands which fetched the parts are not among them, nor are the ones which the card rejected with another Le to be tried (6700 or 6Cxx).
	 * <p>
	 * A response which was not completed has what was returned and the last status word, as when the chain was ended by another command (with 61xx), or by an
	 * error to GET RESPONSE. A GET RESPONSE which does not follow a response in parts is a command of its own.
	 *
	 * @param recording the recording
	 * @return the commands, with the complete responses to them, in the order which they were sent in
	 */

	public static List<TransceiveInvocation> completeExchanges(CardRecording recording) {
		List<TransceiveInvocation> exchanges = new ArrayList<>();

		byte[] command = null;
		ByteArrayOutputStream data = null;
		byte[] status = null;
		boolean more = false;

		for (TransceiveInvocation invocation : recording.getTransceiveInvocations()) {
			byte[] response = invocation.getResponse();
			if (response == null || response.length < 2) {
				// not a response: a command of its own
				if (command != null) {
					exchanges.add(exchange(command, data, status));
					command = null;
				}
				more = false;
				exchanges.add(exchange(invocation.getCommand(), response));
				continue;
			}

			if (more && isGetResponse(invocation.getCommand())) {
				if (isLengthRejection(response)) {
					// what is left of the response is still there: the reader sends the command again, with another Le
					continue;
				}
				data.write(response, 0, response.length - 2);
				status = Arrays.copyOfRange(response, response.length - 2, response.length);
				more = isMore(response);
				continue;
			}

			if (command != null) {
				exchanges.add(exchange(command, data, status));
			}
			command = invocation.getCommand();
			data = new ByteArrayOutputStream();
			data.write(response, 0, response.length - 2);
			status = Arrays.copyOfRange(response, response.length - 2, response.length);
			more = isMore(response);
		}
		if (command != null) {
			exchanges.add(exchange(command, data, status));
		}
		return exchanges;
	}

	/**
	 * @param recording the recording of a card which was read as MTS7 says
	 * @return the MTB, which the card returned to the last GET NEXT DATA or GET DATA of the MTB which it answered with success, in one response or in parts,
	 *         without the status word
	 * @throws IllegalArgumentException if there is no MTB in the recording
	 */

	public static byte[] mobileTicketBundle(CardRecording recording) {
		List<TransceiveInvocation> exchanges = completeExchanges(recording);
		for (int i = exchanges.size() - 1; i >= 0; i--) {
			TransceiveInvocation exchange = exchanges.get(i);
			if (isMobileTicketBundle(exchange.getCommand()) && isSuccess(exchange.getResponse())) {
				byte[] response = exchange.getResponse();
				return Arrays.copyOf(response, response.length - 2);
			}
		}
		throw new IllegalArgumentException("No MTB in the recording");
	}

	private static TransceiveInvocation exchange(byte[] command, ByteArrayOutputStream data, byte[] status) {
		data.write(status, 0, status.length);
		return exchange(command, data.toByteArray());
	}

	private static TransceiveInvocation exchange(byte[] command, byte[] response) {
		TransceiveInvocation exchange = new TransceiveInvocation();
		exchange.setCommand(command);
		exchange.setResponse(response);
		return exchange;
	}

	private static boolean isGetResponse(byte[] command) {
		return command != null && command.length >= 2 && (command[1] & 0xFF) == GET_RESPONSE;
	}

	private static boolean isMobileTicketBundle(byte[] command) {
		if (command == null || command.length < 4) {
			return false;
		}
		int ins = command[1] & 0xFF;
		return ins == GET_NEXT_DATA || (ins == GET_DATA && command[2] == 0x7F && command[3] == 0x21);
	}

	private static boolean isMore(byte[] response) {
		return (response[response.length - 2] & 0xFF) == 0x61;
	}

	private static boolean isSuccess(byte[] response) {
		return response.length >= 2 && (response[response.length - 2] & 0xFF) == 0x90 && response[response.length - 1] == 0x00;
	}

	// the command was not accepted with its Le: wrong length (6700, i.e. an extended Le), or the Le which the card asks for (6Cxx)
	private static boolean isLengthRejection(byte[] response) {
		int sw1 = response[response.length - 2] & 0xFF;
		return response.length == 2 && ((sw1 == 0x67 && response[1] == 0x00) || sw1 == 0x6C);
	}
}
