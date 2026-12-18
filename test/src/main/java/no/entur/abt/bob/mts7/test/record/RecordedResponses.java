package no.entur.abt.bob.mts7.test.record;

import static no.entur.abt.bob.mts7.api.apdu.Mts7CommandLengths.isWrongLeResponse;
import static no.entur.abt.bob.mts7.api.apdu.Mts7CommandLengths.isWrongLengthResponse;

import java.io.ByteArrayOutputStream;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * The responses of a recording as the card gave them in all, with the parts of a response put together.
 * <p>
 * A recording made as the card sent its responses (see {@linkplain no.entur.abt.bob.mts7.test.ExternalReaderCardFactory#createRecordingCard(long)}) has a
 * response which does not fit in one as 61xx, and the rest of it as the responses to the GET RESPONSE commands which the reader sent, any of which the card
 * may have rejected with another Le to be tried (6700 or 6Cxx, which leave what is left of the response where it is). It also has any other command which the
 * card rejected for its lengths (6700 or 6Cxx), before the reader sent it again, as javax.smartcardio does not send a command again itself either. A
 * recording made with javax.smartcardio as it is has the whole response, as it sends GET RESPONSE itself, and a command again with the Le which the card
 * asks for (6Cxx).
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
	 * Nor is a command which the card rejected for its lengths (6700 or 6Cxx), and which the reader then sent again (the next command has the same header):
	 * the card did not execute it.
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

		List<TransceiveInvocation> invocations = recording.getTransceiveInvocations();
		for (int i = 0; i < invocations.size(); i++) {
			TransceiveInvocation invocation = invocations.get(i);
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
				command = null;
			}
			more = false;
			if (isLengthRejection(response) && i + 1 < invocations.size() && isSameHeader(invocation.getCommand(), invocations.get(i + 1).getCommand())) {
				// the card did not execute the command, and the reader sends it again, with other lengths
				continue;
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

	private static boolean isSameHeader(byte[] command, byte[] next) {
		if (command == null || next == null || command.length < 4 || next.length < 4) {
			return false;
		}
		for (int i = 0; i < 4; i++) {
			if (command[i] != next[i]) {
				return false;
			}
		}
		return true;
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
		return response != null && response.length >= 2 && (response[response.length - 2] & 0xFF) == 0x90 && response[response.length - 1] == 0x00;
	}

	// the command was not accepted with its Le: wrong length (6700, i.e. an extended Le), or the Le which the card asks for (6Cxx)
	private static boolean isLengthRejection(byte[] response) {
		return isWrongLengthResponse(response) || isWrongLeResponse(response);
	}
}
