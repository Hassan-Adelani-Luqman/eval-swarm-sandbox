import { useEffect, useState } from "react";

import { ApiError } from "../api/client";

export interface Resource<T> {
  readonly data: T | undefined;
  readonly error: ApiError | undefined;
  readonly loading: boolean;
}

/**
 * Load a resource whenever `key` changes (null = nothing to load). The previous data is
 * kept while the next request is in flight, so views dim instead of flashing empty.
 */
export function useResource<T>(
  key: string | null,
  load: (signal: AbortSignal) => Promise<T>,
): Resource<T> {
  const [state, setState] = useState<Resource<T>>({
    data: undefined,
    error: undefined,
    loading: key !== null,
  });
  useEffect(() => {
    if (key === null) {
      setState({ data: undefined, error: undefined, loading: false });
      return undefined;
    }
    const controller = new AbortController();
    setState((previous) => ({ ...previous, loading: true }));
    load(controller.signal).then(
      (data) => {
        setState({ data, error: undefined, loading: false });
      },
      (reason: unknown) => {
        if (controller.signal.aborted) {
          return;
        }
        const error =
          reason instanceof ApiError ? reason : new ApiError(0, "the oversight API is unreachable");
        setState({ data: undefined, error, loading: false });
      },
    );
    return () => {
      controller.abort();
    };
    // `load` is derived from `key`; reloading on its identity would refetch every render.
  }, [key]);
  return state;
}
