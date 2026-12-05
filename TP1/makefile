.PHONY: test

test: test/test.sh
	chmod +x test/test.sh
	sudo bash test/test.sh

mn-init:
	sudo mn --link tc,loss=10

mn-upload-stop-and-wait:
	time python3 src/upload.py -v -H 10.0.0.1 -p 62418 -s media -n cat.jpg -r STOP_AND_WAIT > upload.log

mn-download-stop-and-wait:
	time python3 src/download.py -v -H 10.0.0.1 -p 62418 -d download -n cat.jpg -r STOP_AND_WAIT > download.log

mn-upload-go-back-n:
	time python3 src/upload.py -v -H 10.0.0.1 -p 62418 -s media -n cat.jpg -r GO_BACK_N > upload.log

mn-download-go-back-n:
	time python3 src/download.py -v -H 10.0.0.1 -p 62418 -d download -n cat.jpg -r GO_BACK_N > download.log

mn-server:
	python3 src/start-server.py -v -H 10.0.0.1 -p 62418 -s storage > server.log &

diff-upload:
	diff media/cat.jpg storage/cat.jpg

diff-download:
	diff storage/cat.jpg download/cat.jpg