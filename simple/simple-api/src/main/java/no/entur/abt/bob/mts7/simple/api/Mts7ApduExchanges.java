package no.entur.abt.bob.mts7.simple.api;

import java.util.ArrayList;
import java.util.List;

public class Mts7ApduExchanges {

	/**
	 * Build exchanges in the order of the commands which a reader sent:
	 *
	 * <pre>
	 * Mts7ApduExchanges exchanges = Mts7ApduExchanges.newBuilder()
	 * 		.withExchange(selectApplicationCommand, selectApplicationResponse)
	 * 		.withExchange(getDataCommand, getDataResponse)
	 * 		.withExchange(internalAuthenticateCommand, internalAuthenticateResponse)
	 * 		.build();
	 * </pre>
	 *
	 * @return a builder without exchanges
	 */

	public static Builder newBuilder() {
		return new Builder();
	}

	public static class Builder {

		private byte[] tagId;
		private final List<Mts7ApduExchange> exchanges = new ArrayList<>();

		private Builder() {
		}

		/**
		 * @param tagId the id of the tag which was read
		 * @return this builder
		 */

		public Builder withTagId(byte[] tagId) {
			this.tagId = tagId;
			return this;
		}

		/**
		 * @param command  a command which the reader sent, after those before it
		 * @param response what the card responded to it
		 * @return this builder
		 */

		public Builder withExchange(byte[] command, byte[] response) {
			exchanges.add(new Mts7ApduExchange(command, response));
			return this;
		}

		public Mts7ApduExchanges build() {
			Mts7ApduExchanges built = new Mts7ApduExchanges();
			built.setTagId(tagId);
			built.setExchanges(new ArrayList<>(exchanges));
			return built;
		}
	}

	private byte[] tagId;

	private List<Mts7ApduExchange> exchanges = new ArrayList<>();

	public boolean add(Mts7ApduExchange e) {
		return exchanges.add(e);
	}

	public void setExchanges(List<Mts7ApduExchange> invocations) {
		this.exchanges = invocations;
	}

	public List<Mts7ApduExchange> getExchanges() {
		return exchanges;
	}

	public void setTagId(byte[] tagId) {
		this.tagId = tagId;
	}

	public byte[] getTagId() {
		return tagId;
	}

	public void add(byte[] command, byte[] response) {
		add(new Mts7ApduExchange(command, response));
	}
}
