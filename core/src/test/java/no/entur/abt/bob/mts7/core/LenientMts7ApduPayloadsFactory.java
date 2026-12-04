package no.entur.abt.bob.mts7.core;

import static no.entur.abt.bob.mts7.core.Mts7ApduPayloadsFactory.getCommandPayload;
import static no.entur.abt.bob.mts7.core.Mts7ApduPayloadsFactory.isContinue;
import static no.entur.abt.bob.mts7.core.Mts7ApduPayloadsFactory.isGetApplicationRelatedDataCommand;
import static no.entur.abt.bob.mts7.core.Mts7ApduPayloadsFactory.isGetDataCommand;
import static no.entur.abt.bob.mts7.core.Mts7ApduPayloadsFactory.isGetNextDataCommand;
import static no.entur.abt.bob.mts7.core.Mts7ApduPayloadsFactory.isInternalAuthenticateCommand;
import static no.entur.abt.bob.mts7.core.Mts7ApduPayloadsFactory.isResponseCommand;
import static no.entur.abt.bob.mts7.core.Mts7ApduPayloadsFactory.isSelectApplication;
import static no.entur.abt.bob.mts7.core.Mts7ApduPayloadsFactory.isSuccess;

import java.io.ByteArrayOutputStream;
import java.util.ArrayList;
import java.util.List;

import no.entur.abt.bob.mts7.api.exception.Mts7Exception;
import no.entur.abt.bob.mts7.core.exception.MalformedCardCommandException;
import no.entur.abt.bob.mts7.simple.api.Mts7ApduExchange;
import no.entur.abt.bob.mts7.simple.api.Mts7ApduExchanges;

/**
 * Extracts as much info as possible, also for partial reads, and from exchanges which are not as a reader following MTS7 sends them: what cannot be made
 * out is left out. Does not throw exceptions.
 * <p>
 * Note that no info can be trusted unless all checks are completed.
 * <p>
 * For the tests of this module: it is not part of the library.
 */

public class LenientMts7ApduPayloadsFactory {

	// CLA, INS, P1 and P2
	private static final int HEADER_LENGTH = 4;

	// SW1 and SW2
	private static final int STATUS_WORD_LENGTH = 2;

	public Mts7ApduPayloads createCard(Mts7ApduExchanges mts7ApduExchanges) throws Mts7Exception {
		Mts7ApduPayloads payloads = new Mts7ApduPayloads();
		if (mts7ApduExchanges == null) {
			return payloads;
		}
		payloads.setTagId(mts7ApduExchanges.getTagId());

		// what can be read: an exchange without a command with a header, or without a response with a status word, says nothing
		List<Mts7ApduExchange> exchanges = new ArrayList<>();
		if (mts7ApduExchanges.getExchanges() != null) {
			for (Mts7ApduExchange exchange : mts7ApduExchanges.getExchanges()) {
				if (isReadable(exchange)) {
					exchanges.add(exchange);
				}
			}
		}

		int index = 0;
		while (index < exchanges.size()) {
			Mts7ApduExchange first = exchanges.get(index);

			// iterate over continue / "response" commands
			int endIndex = index + 1; // exclusive
			while (endIndex < exchanges.size()) {
				Mts7ApduExchange previous = exchanges.get(endIndex - 1);
				Mts7ApduExchange current = exchanges.get(endIndex);
				if (!isContinue(previous.getResponse())) {
					break;
				}
				if (!isResponseCommand(current.getCommand())) {
					break;
				}

				endIndex++;
			}

			Mts7ApduExchange last = exchanges.get(endIndex - 1);

			if (isSuccess(last.getResponse())) {
				// keep contents
				ByteArrayOutputStream bout = new ByteArrayOutputStream(2048);
				for (int i = index; i < endIndex; i++) {
					exchanges.get(i).writeResponsePayload(bout);
				}

				byte[] command = first.getCommand();
				if (isSelectApplication(command)) {
					payloads.setSelectApplicationOutput(bout.toByteArray());
				} else if (isGetApplicationRelatedDataCommand(command)) {
					// which a reader asks for when the select application response does not have it (MTS7 section 4.1.1)
					payloads.setApplicationRelatedDataOutput(bout.toByteArray());
				} else if (isInternalAuthenticateCommand(command)) {
					try {
						byte[] challenge = getCommandPayload(command);

						payloads.setInternalAuthenticateInput(challenge);
						payloads.setInternalAuthenticateOutput(bout.toByteArray());
					} catch (MalformedCardCommandException e) {
						// the lengths of the command do not add up, so the challenge is not known
					}
				} else if (isGetDataCommand(command) || isGetNextDataCommand(command)) {
					// the first MTB is the certificate of the card, as for the other factories: a card may have more
					if (!payloads.hasGetDataOutput()) {
						payloads.setGetDataOutput(bout.toByteArray());
					}
				}
			} else {
				// discard contents
			}

			index = endIndex;
		}

		return payloads;
	}

	private static boolean isReadable(Mts7ApduExchange exchange) {
		if (exchange == null) {
			return false;
		}
		byte[] command = exchange.getCommand();
		byte[] response = exchange.getResponse();

		return command != null && command.length >= HEADER_LENGTH && response != null && response.length >= STATUS_WORD_LENGTH;
	}
}
