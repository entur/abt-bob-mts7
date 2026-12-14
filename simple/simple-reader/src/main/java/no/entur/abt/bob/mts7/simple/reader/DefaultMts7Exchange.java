package no.entur.abt.bob.mts7.simple.reader;

import java.io.IOException;
import java.util.ArrayList;

import no.entur.abt.bob.mts7.simple.api.Mts7ApduExchanges;

public class DefaultMts7Exchange extends Mts7ApduExchanges implements Mts7Exchange {

	protected final Mts7Exchange delegate;

	public DefaultMts7Exchange(Mts7Exchange delegate) {
		this.delegate = delegate;
	}

	@Override
	public byte[] transceive(byte[] command) throws IOException {

		byte[] response = delegate.transceive(command);

		add(command, response);

		return response;
	}

	@Override
	public boolean isExtendedLengthSupported() {
		return delegate.isExtendedLengthSupported();
	}

	/**
	 * Copy the recorded exchanges into a plain {@linkplain Mts7ApduExchanges} without keeping a reference to the delegate.
	 *
	 * @return the recorded exchanges
	 */

	public Mts7ApduExchanges toExchanges() {
		Mts7ApduExchanges result = new Mts7ApduExchanges();
		result.setExchanges(new ArrayList<>(getExchanges()));
		return result;
	}

}
