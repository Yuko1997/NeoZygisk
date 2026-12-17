#[cfg(unix)]
#[derive(Debug, Eq, PartialEq)]
pub(crate) struct SourceStamp {
    dev: u64,
    ino: u64,
    len: u64,
    mtime: i64,
    mtime_nsec: i64,
    ctime: i64,
    ctime_nsec: i64,
}

#[cfg(unix)]
impl SourceStamp {
    pub(crate) fn len(&self) -> u64 {
        self.len
    }
}

#[cfg(unix)]
impl From<&std::fs::Metadata> for SourceStamp {
    fn from(metadata: &std::fs::Metadata) -> Self {
        use std::os::unix::fs::MetadataExt;

        Self {
            dev: metadata.dev(),
            ino: metadata.ino(),
            len: metadata.len(),
            mtime: metadata.mtime(),
            mtime_nsec: metadata.mtime_nsec(),
            ctime: metadata.ctime(),
            ctime_nsec: metadata.ctime_nsec(),
        }
    }
}

#[cfg(unix)]
#[derive(Debug, Eq, PartialEq)]
pub(crate) struct ModuleIdentity {
    name: String,
    source: SourceStamp,
}

#[cfg(unix)]
impl ModuleIdentity {
    pub(crate) fn new(name: String, source: SourceStamp) -> Self {
        Self { name, source }
    }

    pub(crate) fn name(&self) -> &str {
        &self.name
    }
}

pub(crate) fn matches_snapshot<'a, T, K: Eq>(
    old: &'a [T],
    new: &'a [T],
    key: impl Fn(&'a T) -> K,
) -> bool {
    if old.len() != new.len() {
        return false;
    }
    let Some((first, rest)) = old.split_first() else {
        return true;
    };
    let first_key = key(first);
    let Some(position) = new.iter().position(|item| key(item) == first_key) else {
        return false;
    };
    if position == 0 && rest.iter().map(&key).eq(new[1..].iter().map(&key)) {
        return true;
    }
    rest.iter().all(|item| {
        let wanted = key(item);
        new.iter().any(|candidate| key(candidate) == wanted)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_original_membership_including_duplicates() {
        let entries = [("a", 1), ("a", 2), ("b", 1)];
        let mut cases = vec![vec![]];
        for len in 1..=4 {
            for mut code in 0..3usize.pow(len) {
                cases.push(
                    (0..len)
                        .map(|_| {
                            let item = entries[code % 3];
                            code /= 3;
                            item
                        })
                        .collect(),
                );
            }
        }
        for a in &cases {
            for b in &cases {
                let expected = a.len() == b.len() && a.iter().all(|x| b.contains(x));
                assert_eq!(matches_snapshot(a, b, |x| x), expected);
            }
        }
    }
}
