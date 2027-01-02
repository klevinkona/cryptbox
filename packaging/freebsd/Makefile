PORTNAME=	cryptbox
DISTVERSIONPREFIX=	v
DISTVERSION=	1.4.0
CATEGORIES=	net deskutils security

MAINTAINER=	dev@cryptbox.local
COMMENT=	Open-source encrypted multi-account cloud storage powered by rclone
WWW=		https://github.com/klevinkona/cryptbox

LICENSE=	MIT
LICENSE_FILE=	${WRKSRC}/LICENSE

RUN_DEPENDS=	rclone:net/rclone

USES=		cargo pkgconfig xorg
USE_GITHUB=	yes
GH_ACCOUNT=	klevinkona
GH_PROJECT=	cryptbox
USE_XORG=	x11

PLIST_FILES=	bin/cryptbox \
		share/applications/cryptbox.desktop \
		share/icons/hicolor/scalable/apps/cryptbox.svg \
		share/pixmaps/cryptbox.png

post-install:
	${INSTALL_DATA} ${WRKSRC}/packaging/cryptbox.desktop ${STAGEDIR}${PREFIX}/share/applications/
	${MKDIR} ${STAGEDIR}${PREFIX}/share/icons/hicolor/scalable/apps
	${INSTALL_DATA} ${WRKSRC}/packaging/cryptbox.svg ${STAGEDIR}${PREFIX}/share/icons/hicolor/scalable/apps/
	${INSTALL_DATA} ${WRKSRC}/packaging/cryptbox-256.png ${STAGEDIR}${PREFIX}/share/pixmaps/cryptbox.png

.include <bsd.port.mk>
