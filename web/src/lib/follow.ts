// When History may show new rows by itself. Rows only ever move under the pointer if this says yes, so it says yes only
// when nothing is being looked at: the list is at its newest end, the pointer is off it, the tail is not paused, and the
// order is the live one (newest first). A sorted list is a snapshot and never follows; a held list resumes only
// when it is scrolled back to the newest end.
export interface FollowState {
  paused: boolean;
  hovering: boolean;
  atTop: boolean;
  /** Ordered by anything other than the id, newest first. */
  sorted: boolean;
}

export const mayFollow = (s: FollowState): boolean => !s.sorted && !s.paused && !s.hovering && s.atTop;
