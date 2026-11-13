import argparse
from gym_helper.web import create_app


def main():
    parser = argparse.ArgumentParser(description='南京大学体育预约助手')
    parser.add_argument('--host',default='127.0.0.1')
    parser.add_argument('--port',type=int,default=8765)
    args = parser.parse_args()
    app = create_app()
    print(f'预约助手：http://{args.host}:{args.port}',flush=True)
    try:
        from waitress import serve
    except ImportError:
        app.run(host=args.host,port=args.port,debug=False)
    else:
        serve(app,host=args.host,port=args.port,threads=8)


if __name__ == '__main__':
    main()
