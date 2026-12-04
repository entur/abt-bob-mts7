package no.entur.abt.bob.mts7.test.record;

import java.util.Objects;

public class AbstractCardInvocation implements CardInvocation {

	protected long timestamp;
	protected long duration;
	protected Exception exception;
	protected boolean completed;

	public void setCompleted(boolean completed) {
		this.completed = completed;
	}

	public boolean isCompleted() {
		return completed;
	}

	public long getTimestamp() {
		return timestamp;
	}

	public void setTimestamp(long timestamp) {
		this.timestamp = timestamp;
	}

	public long getDuration() {
		return duration;
	}

	public void setDuration(long duration) {
		this.duration = duration;
	}

	public void completed(long timestamp) {
		this.completed = true;
		this.duration = timestamp - this.timestamp;
	}

	public void setException(Exception exception) {
		this.exception = exception;
	}

	public Exception getException() {
		return exception;
	}

	/**
	 * What an exception is in a recording: the name of its class. An exception which was read from a recording says which class it was recorded as.
	 *
	 * @param exception an exception, or null
	 * @return the name of its class, or null
	 */

	public static String getExceptionType(Exception exception) {
		if (exception == null) {
			return null;
		}
		if (exception instanceof RecordedCardException) {
			return ((RecordedCardException) exception).getType();
		}
		return exception.getClass().getName();
	}

	private static String getExceptionMessage(Exception exception) {
		return exception != null ? exception.getMessage() : null;
	}

	@Override
	public int hashCode() {
		return Objects.hash(completed, duration, getExceptionType(exception), getExceptionMessage(exception), timestamp);
	}

	@Override
	public boolean equals(Object obj) {
		if (this == obj)
			return true;
		if (obj == null)
			return false;
		if (getClass() != obj.getClass())
			return false;
		AbstractCardInvocation other = (AbstractCardInvocation) obj;
		// exceptions do not have equals: an invocation is the same as the one which is read from its recording if the exception is of the same class, with
		// the same message
		return completed == other.completed && duration == other.duration && Objects.equals(getExceptionType(exception), getExceptionType(other.exception))
				&& Objects.equals(getExceptionMessage(exception), getExceptionMessage(other.exception)) && timestamp == other.timestamp;
	}

}
