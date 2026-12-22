# DoodleOS App Store files

The apps in the DoodleOS App Store. They're attached to the **App Store files** release. DoodleOS downloads them from
there and checks each file's checksum and signatures before it installs anything.

To get apps, use the App Store in DoodleOS or https://doodleos-cloud.kvchub.com/#browse.
To publish one, see https://doodleos-cloud.kvchub.com/publish/.

## How apps get here

Every 5 minutes, [the approvals job](.github/workflows/approve.yml) looks at the apps waiting in the DoodleOS cloud:

- **Has a good Doodle Signature** (the free notary checked it): it's uploaded here and listed in the App Store.
- **No Doodle Signature, or the file doesn't check out:** turned down, and the developer sees why.
- **Named like a well-known app:** a person looks at it first.

`tools/` has the program that does this (`cloud-admin.py auto`), the package checker from the DoodleOS SDK, and the
notary's public key.
