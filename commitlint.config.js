module.exports = {
  parserPreset: {
    parserOpts: {
      // Match uftrace's "<subject>: <description>" style.  The subject is a
      // subsystem or component name rather than a Conventional Commits type,
      // so no fixed type list is enforced.
      headerPattern: /^([a-z][a-z0-9_/-]*): (.+)$/,
      headerCorrespondence: ['type', 'subject'],
    },
  },
  // uftrace creates merge commits such as "Merge 'branch' branch", which are
  // not covered by commitlint's default ignore patterns.
  ignores: [(commit) => /^Merge /.test(commit)],
  rules: {
    'type-empty': [2, 'never'],
    'type-case': [2, 'always', 'lower-case'],
    'subject-empty': [2, 'never'],
    'subject-case': [2, 'always', 'sentence-case'],
    'subject-full-stop': [2, 'never', '.'],
    'header-max-length': [2, 'always', 72],
    // Require a blank line between the subject and the body or footer.
    'body-leading-blank': [2, 'always'],
  },
};
