package no.entur.abt.bob.mts7.reader;

import java.io.IOException;
import java.util.Arrays;
import java.util.Random;

import no.entur.abt.bob.mts7.api.apdu.CommandAPDU;
import no.entur.abt.bob.mts7.api.exception.Mts7Exception;
import no.entur.abt.bob.mts7.reader.processor.Mts7Processor;
import no.entur.abt.bob.mts7.simple.api.Mts7ApduExchanges;
import no.entur.abt.bob.mts7.simple.reader.DefaultMts7Exchange;
import no.entur.abt.bob.mts7.simple.reader.Mts7ApduExchangesFactory;
import no.entur.abt.bob.mts7.simple.reader.Mts7Exchange;

/**
 * 
 * Card factory which does minimal work to gather the card data while also feeding an underlying processor.
 * <p>
 * Instances are thread safe (given that the random is), so a single instance can be shared by all card readers.
 *
 */

public class ProcessorMts7ApduExchangesFactory extends Mts7ApduExchangesFactory {

	public ProcessorMts7ApduExchangesFactory() {
		super();
	}

	public ProcessorMts7ApduExchangesFactory(Random random) {
		super(random);
	}

	public Mts7ApduExchanges create(Mts7Exchange mts7Exchange, Mts7Processor processor, byte[] selectApplicationResponse)
			throws IOException, Mts7Exception, InterruptedException {
		DefaultMts7Exchange result = new DefaultMts7Exchange(mts7Exchange);

		// go via the recording exchange so that the commands and responses end up in the result
		byte[] applicationRelatedData = handleSelectApplication(result, processor, selectApplicationResponse);

		handleGetNextData(result, processor, useExtendedLength(result.isExtendedLengthSupported(), applicationRelatedData));

		handleInternalAuthenticate(result, processor);

		return result.toExchanges();
	}

	/**
	 * Select the application, and get the application-related data if the select application response does not have it.
	 *
	 * @param mts7Exchange              the card
	 * @param processor                 gets the responses
	 * @param selectApplicationResponse the response to select application, if it has already been sent, otherwise null
	 * @return the response which has the application-related data: to select application, or to GET DATA of it; or null if it could not be retrieved
	 * @throws IOException   if the card cannot be reached
	 * @throws Mts7Exception if the card does not select the application, or does not return the application-related data
	 */

	protected byte[] handleSelectApplication(DefaultMts7Exchange mts7Exchange, Mts7Processor processor, byte[] selectApplicationResponse)
			throws IOException, Mts7Exception {
		byte[] response = handleSelectApplication(selectApplicationResponse, mts7Exchange);
		if (response != null) {
			processor.onSelectApplicationResponseApdu(response);
		} else {
			// the rest of the response could not be retrieved, so it is as if it does not have the application-related data
			processor.onSelectApplication(new byte[0]);
		}

		if (response == null || !hasApplicationRelatedData(response)) {
			// the card need not return it in the select application response (MTS7 section 4.1.1)
			byte[] applicationRelatedData = handleGetApplicationRelatedDataIfPossible(mts7Exchange);
			if (applicationRelatedData != null) {
				processor.onApplicationRelatedDataResponseApdu(applicationRelatedData);
			}
			// otherwise the processor reports that it is missing, once it has checked the card
			return applicationRelatedData;
		}
		return response;
	}

	protected void handleInternalAuthenticate(Mts7Exchange mts7Exchange, Mts7Processor processor) throws IOException, Mts7Exception {
		// random bytes, i.e. same as SHA-256
		byte[] command = createInternalAuthenticateCommand();
		byte[] response = handleInternalAuthenticate(mts7Exchange, command);

		byte[] challenge = new CommandAPDU(command).getData();

		processor.onInternalAuthenticate(challenge, Arrays.copyOf(response, response.length - 2));
	}

	protected void handleGetNextData(Mts7Exchange mts7Exchange, Mts7Processor processor, boolean extendedLength) throws IOException, Mts7Exception {
		byte[] response = handleGetNextData(mts7Exchange, extendedLength);

		processor.onGetData(Arrays.copyOf(response, response.length - 2));
	}

}
