// Forest hosts: folders on open hosts, each at its main key. Runs in a browser or in Node. See README.md.

export { CODES, type Code } from './codes.ts'
export { HostError } from './fail.ts'
export { type Json, canonical, parseCanonical } from './canonical.ts'
export {
  KEY_ID,
  MAX_FUTURE_MS,
  MAX_PATH,
  PATH,
  PROFILE_PATH,
  PROOF_SEGMENT,
  VERSION,
  type Body,
  type Entry,
  type Fields,
  type Writer,
  checkFields,
  checkPath,
  checkProfileSignature,
  checkSignedBy,
  entry,
  folderIdOf,
  isDelete,
  isNewer,
  profileEntry,
  readEntry,
  signEntry,
  signedBytes,
  splitEntries,
} from './entry.ts'
export {
  MAX_HOSTS,
  RIGHTS,
  type Knock,
  type ListedKey,
  type ProfileBody,
  type Right,
  checkProfileBody,
  checkUpdate,
  folderKeyOf,
  hostsOf,
  isHttpsOrLoopback,
  keysOf,
  knockOf,
  normalizeOrigin,
  startOf,
} from './profile.ts'
export { type NoteContents, endKey, giveNotes, listKey, makeNote, mergeProfiles, openNote } from './notes.ts'
export { type Ignored, type View, liveContent, viewFolder } from './view.ts'
export { type Opened, lockFile, lockedEntry, openEntry, openFile } from './locked.ts'
export { FILE_KEY, LOCKED_FILE_TYPE, MEDIA_TYPE, type FileName, type LockedFile, checkFiles, checkLockedFiles, fileOf, isMediaType, lockedFileName } from './files.ts'
export { MAIN_KEY_PROOF_PATH, type ShownProfile, mainKeyProofBody, profileOf } from './proofs.ts'
export {
  ENTRIES_TYPE,
  MAX_ENTRY_READ,
  MAX_FILE_READ,
  MAX_FILE_REDIRECTS,
  READ_TIMEOUT_MS,
  type FileOutcome,
  type Page,
  type Payment,
  type Reach,
  type ReadHow,
  type ReadOptions,
  type Result,
  type WriteHow,
  type WriteOutcome,
  fetchFile,
  getFile,
  readAll,
  readFolder,
  readPage,
  upload,
  write,
} from './client.ts'
