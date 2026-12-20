package rpc

import (
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/pasarguard/node/backend"
)

// syncErrorCode is the code of a failed user sync. A backend that is busy or
// restarting marks its error retry-later (backend.RetryLaterError): that is
// Unavailable, so a client retries the batch as a whole. Anything else is
// Internal, which bridge 0.9.4 reads as its users being refused and narrows
// down by splitting the batch.
func syncErrorCode(err error) codes.Code {
	if backend.IsRetryLater(err) {
		return codes.Unavailable
	}
	return codes.Internal
}

// syncUsersError is what SyncUsers answers for err: the error as it is
// (gRPC Unknown), or Unavailable with the same text when it is retry-later.
func syncUsersError(err error) error {
	if backend.IsRetryLater(err) {
		return status.Error(codes.Unavailable, err.Error())
	}
	return err
}

// startError is what Start answers for err. A backend that does not come up
// is FailedPrecondition: the server is not in a state to run this start, which
// is what the panel shows the admin along with the reason. Unavailable and
// Internal are left alone on purpose: the user sync gives them a meaning of
// their own (retry the batch, users refused), and a failed start is neither.
func startError(err error) error {
	return status.Error(codes.FailedPrecondition, err.Error())
}
