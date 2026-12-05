package no.entur.abt.bob.mts7.test.record.bob;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.util.List;

import no.entur.abt.bob.mts7.api.util.ByteArrayHexStringConverter;
import no.entur.abt.bob.mts7.test.record.AbstractCardRecordingAnalyzer;
import no.entur.abt.bob.mts7.test.record.CardInvocation;
import no.entur.abt.bob.mts7.test.record.TransceiveInvocation;

public class Mts7CardRecordingAnalyzer extends AbstractCardRecordingAnalyzer {

	public interface Listener {

		void onSelectApplicationCommand(byte[] commandApdu) throws IOException;

		void onSelectApplicationResponse(byte[] responseApdu) throws IOException;

		/**
		 * GET DATA of the application-related data (6E), which a reader sends when the select application response does not have it.
		 *
		 * @param commandApdu the command
		 * @throws IOException if the command cannot be handled
		 */

		default void onGetApplicationRelatedDataCommand(byte[] commandApdu) throws IOException {
		}

		/**
		 * @param responseApdu the response to GET DATA of the application-related data (6E)
		 * @throws IOException if the response cannot be handled
		 */

		default void onGetApplicationRelatedDataResponse(byte[] responseApdu) throws IOException {
		}

		void onGetNextDataCommand(byte[] commandApdu) throws IOException;

		void onGetNextDataResponse(byte[] responseApdu) throws IOException;

		void onInternalAuthenticateCommand(byte[] commandApdu) throws IOException;

		void onInternalAuthenticateResponse(byte[] responseApdu) throws IOException;

	}

	protected Listener listener;

	// the current (last) command
	protected Mts7CardCommandType command;

	// the last command which was not GET RESPONSE: the one which a response in parts (61xx and GET RESPONSE) is the response to
	protected Mts7CardCommandType chainedCommand;

	// the data of the parts so far of such a response, or null if no response is in parts
	protected ByteArrayOutputStream chainedResponse;

	public Mts7CardRecordingAnalyzer() {
		for (Mts7CardCommandType command : Mts7CardCommandType.values()) {
			addCommandIdentifier(command.getBytes(), command.getName());
		}
	}

	public Mts7CardRecordingAnalyzer(Listener listener) {
		this();
		this.listener = listener;
	}

	public void process(List<CardInvocation> invocations) throws IOException {

		for (CardInvocation cardInvocation : invocations) {
			if (cardInvocation instanceof TransceiveInvocation) {
				TransceiveInvocation transceive = (TransceiveInvocation) cardInvocation;

				processCommand(transceive.getCommand());
				processResponse(transceive.getResponse());
			}
		}
	}

	public Mts7CardCommandType processCommand(byte[] commandApdu) throws IOException {
		command = Mts7CardCommandType.parseCommandApdu(commandApdu);
		if (command != null) {
			if (command != Mts7CardCommandType.GET_RESPONSE) {
				// a new command: the rest of a response in parts is not asked for
				chainedCommand = command;
				chainedResponse = null;
			}

			switch (command) {
			case SELECT_APPLICATION: {
				listener.onSelectApplicationCommand(commandApdu);
				break;
			}
			case GET_APPLICATION_RELATED_DATA: {
				listener.onGetApplicationRelatedDataCommand(commandApdu);
				break;
			}
			case GET_DATA_COMMAND:
			case GET_NEXT_DATA_COMMAND: {
				listener.onGetNextDataCommand(commandApdu);
				break;
			}
			case GET_RESPONSE: {
				// the rest of the response to the previous command, which has no event of its own
				break;
			}
			case INTERNAL_AUTHENTICATE: {
				listener.onInternalAuthenticateCommand(commandApdu);
				break;
			}
			default: {
				throw new IllegalStateException("Unknown command " + command);
			}
			}
			return command;
		} else {
			throw new IllegalStateException("Unknown command " + ByteArrayHexStringConverter.toHexString(commandApdu));
		}
	}

	/**
	 * A response which the card returns in parts (61xx, and the rest for GET RESPONSE) is put together, so that the listener gets the whole response, with the
	 * status word of its last part, when the last part has come.
	 *
	 * @param responseApdu the response to the last command
	 * @throws IOException if the listener cannot handle the response
	 */

	public void processResponse(byte[] responseApdu) throws IOException {
		if (command == Mts7CardCommandType.GET_RESPONSE && chainedResponse == null) {
			// not the rest of anything
			return;
		}
		if (isMore(responseApdu)) {
			if (chainedResponse == null) {
				chainedResponse = new ByteArrayOutputStream();
			}
			chainedResponse.write(responseApdu, 0, responseApdu.length - 2);
			return;
		}
		if (chainedResponse != null) {
			// the last part
			chainedResponse.write(responseApdu, 0, responseApdu.length);
			responseApdu = chainedResponse.toByteArray();
			chainedResponse = null;
		}

		switch (command == Mts7CardCommandType.GET_RESPONSE ? chainedCommand : command) {
		case SELECT_APPLICATION: {
			listener.onSelectApplicationResponse(responseApdu);
			break;
		}
		case GET_APPLICATION_RELATED_DATA: {
			listener.onGetApplicationRelatedDataResponse(responseApdu);
			break;
		}
		case GET_DATA_COMMAND:
		case GET_NEXT_DATA_COMMAND: {
			listener.onGetNextDataResponse(responseApdu);
			break;
		}
		case INTERNAL_AUTHENTICATE: {
			listener.onInternalAuthenticateResponse(responseApdu);
			break;
		}
		default: {
			throw new IllegalStateException("Unknown command " + command);
		}
		}
	}

	private static boolean isMore(byte[] responseApdu) {
		return responseApdu.length >= 2 && responseApdu[responseApdu.length - 2] == 0x61;
	}

}
