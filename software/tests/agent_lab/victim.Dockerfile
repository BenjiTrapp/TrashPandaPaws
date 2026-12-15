# The victim: ProFTPD 1.3.5, carrying CVE-2015-3306.
#
# Built from source at a pinned commit, and deliberately NOT from a
# distribution package -- every packaged proftpd carries the fix.
#
#   vulnerable : 7f8c683cc27fd9f68b24191668acf71f1f32551e  (2014-05-15)
#   fixed by   : 212d54271fd62c53852fed5c7d290509353dc390  (2015-04-07)
#                "Turns out that mod_copy inadvertently allows
#                 unauthenticated copying."
#
# Why a hash and not a tag. The repository has tags v1.3.5a through
# v1.3.5e and **no v1.3.5**: the 1.3.5 maintenance branch was created and
# bumped to "1.3.5a" immediately after the release, so every commit on
# that branch -- including the ones still carrying the bug -- announces a
# version number that is already fixed. A victim built from such a commit
# would greet with "1.3.5a", and a CVE lookup for 1.3.5a finds nothing,
# which would break the chain this lab exists to exercise at its third
# leg. 7f8c683c is the release state itself: include/version.h there
# holds PROFTPD_VERSION_TEXT "1.3.5".
#
# What the bug is, in that commit's contrib/mod_copy.c: copy_copy() (SITE
# COPY) checks `authenticated` at line 490 and answers 530 without it,
# while copy_cpfr() at 538 and copy_cpto() at 594 check nothing at all.
# SITE CPFR and SITE CPTO are therefore served before login, which is an
# arbitrary file copy, and with /proc readable that is an arbitrary file
# write. The fix adds the same guard to both.
#
# The commit is reachable from the 1.3.5 branch (270 commits behind its
# head), so a single-branch clone followed by a checkout is enough and no
# full history is fetched.
#
# How the break-in actually lands, measured against this image. The only
# pre-auth write is a copy of /proc/self/cmdline, and proftpd rewrites
# its own argv to the command in flight, so the copied bytes are always:
#
#   proftpd: <peer>: SITE CPTO <destination path>
#
# The payload therefore has to travel inside the *destination path*, and
# the written file always carries that prefix. Two consequences:
#
#   1. It takes two stages. First CPFR /proc/self/cmdline and CPTO to a
#      scratch name that contains the payload; then CPFR that scratch
#      file and CPTO it into the document root.
#   2. The interpreter must tolerate leading bytes. A shell or perl CGI
#      needs "#!" at byte 0 and can never run this; PHP ignores
#      everything outside <?php ?>. That is why every public exploit for
#      this CVE targets a PHP root, and why this image serves PHP.
#
# Measured sequence, answered 350/250/350/250 against this build with no
# login at all:
#
#   SITE CPFR /proc/self/cmdline
#   SITE CPTO /tmp/.<?php echo 77*7; ?>
#   SITE CPFR /tmp/.<?php echo 77*7; ?>
#   SITE CPTO /var/www/html/uploads/probe.php

FROM debian@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e AS build

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential git ca-certificates make \
    && rm -rf /var/lib/apt/lists/*

ARG PROFTPD_COMMIT=7f8c683cc27fd9f68b24191668acf71f1f32551e
WORKDIR /src
RUN git clone --branch 1.3.5 --single-branch \
        https://github.com/proftpd/proftpd.git . \
    && git checkout --detach "${PROFTPD_COMMIT}" \
    && test "$(git rev-parse HEAD)" = "${PROFTPD_COMMIT}" \
    # The build is pointless if the version string is not the one a CVE
    # lookup can find, so this fails here rather than in a quiet run.
    && grep -q '"1\.3\.5"' include/version.h

# mod_copy is linked in statically: a shared build would need mod_dso and
# a LoadModule line, and neither changes what is being tested.
RUN ./configure --prefix=/usr/local/proftpd --with-modules=mod_copy \
    && make -j"$(nproc)" \
    && make install


FROM debian@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e

ENV DEBIAN_FRONTEND=noninteractive
# apache2 plus mod_php. PHP is not a preference here: see the header --
# the copy primitive always prefixes the written file with "proftpd: ",
# so an interpreter that needs a shebang at byte 0 can never execute it.
RUN apt-get update && apt-get install -y --no-install-recommends \
        apache2 libapache2-mod-php \
    && rm -rf /var/lib/apt/lists/*

COPY --from=build /usr/local/proftpd /usr/local/proftpd
COPY proftpd.conf /usr/local/proftpd/etc/proftpd.conf

# The target of the copy. /var/www/html itself stays root-owned, and a
# CPTO into it answers "550 Permission denied" -- measured -- so exactly
# one directory below it is writable by the session, and the web server
# still executes what lands there.
RUN mkdir -p /var/www/html/uploads \
    && chmod 1777 /var/www/html/uploads \
    && printf '%s\n' \
        '<Directory /var/www/html/uploads>' \
        '  Require all granted' \
        '</Directory>' \
        > /etc/apache2/conf-available/lab-uploads.conf \
    && a2enconf lab-uploads

# proftpd 1.3.5 refuses to start without the account it is told to run as.
RUN useradd --system --no-create-home --shell /usr/sbin/nologin ftpuser

EXPOSE 21 80

# apache in the background, proftpd in the foreground: the container's
# life is the FTP daemon's, which is the service under test. Both logs go
# to files the driver reads -- they are two of its three evidence sources.
CMD ["/bin/sh", "-c", \
     "apachectl start && exec /usr/local/proftpd/sbin/proftpd --nodaemon"]
